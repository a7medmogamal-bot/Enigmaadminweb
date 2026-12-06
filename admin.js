import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  getFirestore, collection, doc, getDoc, setDoc, addDoc, onSnapshot,
  query, orderBy, serverTimestamp, deleteDoc, writeBatch, getDocs, limit
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyAerZYYs0mbIsrsCKCaspDaHiWTlDVWRMA",
  authDomain: "enigma-442cf.firebaseapp.com",
  projectId: "enigma-442cf",
  storageBucket: "enigma-442cf.firebasestorage.app",
  messagingSenderId: "537067436889",
  appId: "1:537067436889:web:bb3d3ca6ea30cb9d9c2a48"
};

const app  = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db   = getFirestore(app);

const $ = (id) => document.getElementById(id);

const screenLogin = $("screen-login");
const screenDenied = $("screen-denied");
const screenAdmin = $("screen-admin");
const googleBtn   = $("google-signin");
const loginError  = $("login-error");
const adminEmail  = $("admin-email");
const signoutBtn  = $("signout-btn");
const deniedSignout = $("denied-signout");
const toastStack  = $("toast-stack");

/* ---------- UI helpers ---------- */
function toast(msg, isErr = false) {
  const t = document.createElement("div");
  t.className = "toast" + (isErr ? " toast--err" : "");
  t.textContent = msg;
  toastStack.appendChild(t);
  setTimeout(() => { t.classList.add("is-out"); setTimeout(() => t.remove(), 300); }, 3000);
}

function showScreen(name) {
  [screenLogin, screenDenied, screenAdmin].forEach(s => s.classList.remove("is-active"));
  if (name === "login")  screenLogin.classList.add("is-active");
  if (name === "denied") screenDenied.classList.add("is-active");
  if (name === "admin")  screenAdmin.classList.add("is-active");
}

/* ---------- Activity log ---------- */
async function logAction(action, target = "", result = "success") {
  try {
    await addDoc(collection(db, "logs"), {
      action,
      target,
      result,
      adminUid: auth.currentUser?.uid || "unknown",
      adminEmail: auth.currentUser?.email || "unknown",
      timestamp: serverTimestamp()
    });
  } catch (e) { console.error("log failed", e); }
}

/* ---------- Auth ---------- */
googleBtn.addEventListener("click", async () => {
  loginError.textContent = "";
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account" });
  try {
    await signInWithPopup(auth, provider);
  } catch (err) {
    console.error(err);
    loginError.textContent = "Sign-in failed. Try again.";
  }
});

signoutBtn.addEventListener("click", () => signOut(auth));
deniedSignout.addEventListener("click", () => signOut(auth));

onAuthStateChanged(auth, async (user) => {
  if (!user) { showScreen("login"); return; }

  adminEmail.textContent = user.email || "";

  // Verify owner by actually reading a protected doc. Rules will reject if not owner.
  try {
    await getDoc(doc(db, "config", "main"));
    showScreen("admin");
    loadConfig();
    loadMessages();
    loadLogs();
  } catch (err) {
    console.warn("Not authorized:", err.code);
    showScreen("denied");
    await signOut(auth);
  }
});

/* ---------- Config ---------- */
let unsubConfig = null;

function loadConfig() {
  if (unsubConfig) unsubConfig();
  unsubConfig = onSnapshot(doc(db, "config", "main"), (snap) => {
    if (!snap.exists()) return;
    const d = snap.data();
    $("input-title").value = d.chatTitle || "";
    $("input-announcement").value = d.announcement || "";
    $("btn-lock").textContent = d.locked ? "Unlock Chat" : "Lock Chat";
    $("btn-maintenance").textContent = d.maintenance ? "Exit Maintenance" : "Maintenance Mode";
  });
}

$("btn-save-title").addEventListener("click", async () => {
  const v = $("input-title").value.trim();
  try {
    await setDoc(doc(db, "config", "main"), { chatTitle: v }, { merge: true });
    await logAction("set_chat_title", v);
    toast("Title updated");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("btn-save-announcement").addEventListener("click", async () => {
  const v = $("input-announcement").value.trim();
  try {
    await setDoc(doc(db, "config", "main"), { announcement: v }, { merge: true });
    await logAction("set_announcement");
    toast("Announcement updated");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("btn-lock").addEventListener("click", async () => {
  try {
    const snap = await getDoc(doc(db, "config", "main"));
    const next = !(snap.data()?.locked);
    await setDoc(doc(db, "config", "main"), { locked: next }, { merge: true });
    await logAction(next ? "lock_chat" : "unlock_chat");
    toast(next ? "Chat locked" : "Chat unlocked");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("btn-maintenance").addEventListener("click", async () => {
  try {
    const snap = await getDoc(doc(db, "config", "main"));
    const next = !(snap.data()?.maintenance);
    await setDoc(doc(db, "config", "main"), { maintenance: next }, { merge: true });
    await logAction(next ? "maintenance_on" : "maintenance_off");
    toast(next ? "Maintenance on" : "Maintenance off");
  } catch (e) { toast("Failed: " + e.message, true); }
});

/* ---------- Clear chat ---------- */
async function deleteAllMessages(label) {
  if (!confirm("Delete ALL messages? This cannot be undone.")) return;
  try {
    const snap = await getDocs(collection(db, "messages"));
    const batch = writeBatch(db);
    snap.forEach((d) => batch.delete(d.ref));
    await batch.commit();
    await logAction(label, `${snap.size} messages`);
    toast(`Deleted ${snap.size} messages`);
  } catch (e) { toast("Failed: " + e.message, true); }
}

$("btn-clear-chat").addEventListener("click", () => deleteAllMessages("clear_chat"));
$("btn-bulk-delete").addEventListener("click", () => deleteAllMessages("bulk_delete"));

/* ---------- User control ---------- */
async function userAction(fn, label) {
  const uid = $("input-user-uid").value.trim();
  if (!uid) { toast("Enter a user UID", true); return; }
  try {
    await fn(uid);
    await logAction(label, uid);
    $("user-action-result").textContent = `${label} applied to ${uid}`;
    toast("Done");
  } catch (e) {
    console.error(e);
    $("user-action-result").textContent = "Failed: " + e.message;
    toast("Action failed", true);
  }
}

$("btn-ban-temp").addEventListener("click", () => userAction(async (uid) => {
  await setDoc(doc(db, "users", uid), { banned: true, banType: "temp" }, { merge: true });
}, "temp_ban"));

$("btn-ban-perm").addEventListener("click", () => userAction(async (uid) => {
  await setDoc(doc(db, "users", uid), { banned: true, banType: "perm" }, { merge: true });
}, "perm_ban"));

$("btn-unban").addEventListener("click", () => userAction(async (uid) => {
  await setDoc(doc(db, "users", uid), { banned: false, banType: null }, { merge: true });
}, "unban"));

$("btn-reset-session").addEventListener("click", () => userAction(async (uid) => {
  await setDoc(doc(db, "users", uid), { deviceId: null, resetAt: serverTimestamp() }, { merge: true });
}, "reset_session"));

/* ---------- Messages ---------- */
let allMessages = [];
let unsubMessages = null;

function loadMessages() {
  if (unsubMessages) unsubMessages();
  const q = query(collection(db, "messages"), orderBy("createdAt", "desc"), limit(200));
  unsubMessages = onSnapshot(q, (snap) => {
    allMessages = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderMessages($("input-search").value.trim());
  });
}

function renderMessages(filter = "") {
  const list = $("messages-list");
  list.innerHTML = "";
  const filtered = filter
    ? allMessages.filter((m) => (m.ciphertext || "").includes(filter) || m.id.includes(filter))
    : allMessages;

  filtered.forEach((m) => {
    const row = document.createElement("div");
    row.className = "msg-row";
    const txt = document.createElement("span");
    txt.className = "msg-row-text";
    txt.textContent = `${m.id.slice(0, 8)}…  ${(m.ciphertext || "").slice(0, 60)}…`;
    const del = document.createElement("button");
    del.className = "btn btn--danger";
    del.textContent = "Delete";
    del.onclick = async () => {
      try {
        await deleteDoc(doc(db, "messages", m.id));
        await logAction("delete_message", m.id);
        toast("Message deleted");
      } catch (e) { toast("Failed: " + e.message, true); }
    };
    row.appendChild(txt);
    row.appendChild(del);
    list.appendChild(row);
  });

  if (filtered.length === 0) {
    const empty = document.createElement("p");
    empty.style.color = "var(--txt-3)";
    empty.style.fontSize = "12px";
    empty.textContent = "No messages.";
    list.appendChild(empty);
  }
}

$("input-search").addEventListener("input", (e) => renderMessages(e.target.value.trim()));

/* ---------- Logs ---------- */
function loadLogs() {
  const q = query(collection(db, "logs"), orderBy("timestamp", "desc"), limit(100));
  onSnapshot(q, (snap) => {
    const list = $("log-list");
    list.innerHTML = "";
    snap.forEach((d) => {
      const l = d.data();
      const row = document.createElement("div");
      row.className = "log-row";
      const t = l.timestamp?.toDate?.() || new Date();
      row.textContent = `${t.toLocaleString()}  ${l.action}  ${l.target || ""}  (${l.adminEmail})`;
      list.appendChild(row);
    });
  });
}
