/* ============================================================
   ENIGMA ADMIN — Full Logic
   ============================================================ */

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  getFirestore,
  collection,
  doc,
  getDoc,
  getDocs,
  setDoc,
  addDoc,
  onSnapshot,
  query,
  orderBy,
  serverTimestamp,
  deleteDoc,
  writeBatch,
  limit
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

/* ---------- DOM refs ---------- */
const loginScreen   = $("login-screen");
const dashboard     = $("dashboard");
const googleBtn     = $("google-signin");
const loginStatus   = $("login-status");
const sidebarEmail  = $("sidebar-email");
const signoutBtn    = $("signout-btn");
const viewTitle     = $("view-title");
const connDot       = $("conn-dot");
const connText      = $("conn-text");
const toastStack    = $("toast-stack");

/* ---------- Toast ---------- */
function toast(msg, isErr = false) {
  const t = document.createElement("div");
  t.className = "toast" + (isErr ? " toast--err" : "");
  t.textContent = msg;
  toastStack.appendChild(t);
  setTimeout(() => {
    t.classList.add("is-out");
    setTimeout(() => t.remove(), 280);
  }, 3000);
}

/* ---------- Login status ---------- */
function setLoginStatus(msg, ok = false) {
  loginStatus.textContent = msg;
  loginStatus.classList.toggle("is-ok", ok);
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
  } catch (e) {
    console.error("log failed:", e);
  }
}

/* ---------- Auth ---------- */
googleBtn.addEventListener("click", async () => {
  setLoginStatus("");
  googleBtn.disabled = true;
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account" });
  try {
    await signInWithPopup(auth, provider);
    setLoginStatus("Verifying authorization…", true);
  } catch (err) {
    console.error(err);
    googleBtn.disabled = false;
    setLoginStatus("Sign-in failed. Try again.");
  }
});

signoutBtn.addEventListener("click", async () => {
  try { await signOut(auth); } catch (e) { console.error(e); }
});

onAuthStateChanged(auth, async (user) => {
  if (!user) {
    loginScreen.classList.add("is-active");
    dashboard.classList.remove("is-active");
    googleBtn.disabled = false;
    return;
  }

  try {
    // Rules only allow owner to read /config/main.
    await getDoc(doc(db, "config", "main"));

    // Authorized
    sidebarEmail.textContent = user.email || "";
    loginScreen.classList.remove("is-active");
    dashboard.classList.add("is-active");
    setLoginStatus("");

    startLiveData();
  } catch (err) {
    console.warn("Not authorized:", err.code);
    setLoginStatus("This account is not authorized.");
    await signOut(auth);
  }
});

/* ---------- Navigation ---------- */
const navItems = document.querySelectorAll(".nav-item");
const views    = document.querySelectorAll(".view");

navItems.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.view;
    navItems.forEach((b) => b.classList.toggle("is-active", b === btn));
    views.forEach((v) => v.classList.toggle("is-active", v.dataset.view === target));

    const titles = {
      overview: "Overview",
      users: "Users",
      messages: "Messages",
      config: "Configuration",
      logs: "Activity Log"
    };
    viewTitle.textContent = titles[target] || "Dashboard";
  });
});

/* ---------- Live data ---------- */
let unsubConfig    = null;
let unsubUsers     = null;
let unsubMessages  = null;
let unsubLogs      = null;

let usersCache     = [];
let messagesCache  = [];

function setConnection(on) {
  connDot.className = "status-dot " + (on ? "is-on" : "is-off");
  connText.textContent = on ? "Live" : "Offline";
}

function startLiveData() {
  setConnection(true);
  loadConfig();
  loadUsers();
  loadMessages();
  loadLogs();
}

/* ============================================================
   CONFIG
   ============================================================ */
function loadConfig() {
  if (unsubConfig) unsubConfig();
  unsubConfig = onSnapshot(doc(db, "config", "main"), (snap) => {
    if (!snap.exists()) return;
    const d = snap.data();

    $("cfg-title").value = d.chatTitle || "";
    $("cfg-announcement").value = d.announcement || "";

    $("cfg-lock").dataset.on        = String(!!d.locked);
    $("cfg-maintenance").dataset.on = String(!!d.maintenance);

    $("stat-chat").textContent = d.locked ? "Locked" : (d.maintenance ? "Maintenance" : "Open");
    $("stat-chat").className = "stat-value " + (d.locked ? "is-bad" : "is-ok");
  }, (err) => {
    console.error(err);
    setConnection(false);
  });
}

$("cfg-save-title").addEventListener("click", async () => {
  const v = $("cfg-title").value.trim();
  try {
    await setDoc(doc(db, "config", "main"), { chatTitle: v }, { merge: true });
    await logAction("set_chat_title", v);
    toast("Title saved");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("cfg-save-announcement").addEventListener("click", async () => {
  const v = $("cfg-announcement").value.trim();
  try {
    await setDoc(doc(db, "config", "main"), { announcement: v }, { merge: true });
    await logAction("set_announcement");
    toast("Announcement saved");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("cfg-lock").addEventListener("click", async () => {
  const btn = $("cfg-lock");
  const next = btn.dataset.on !== "true";
  try {
    await setDoc(doc(db, "config", "main"), { locked: next }, { merge: true });
    await logAction(next ? "lock_chat" : "unlock_chat");
    toast(next ? "Chat locked" : "Chat unlocked");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("cfg-maintenance").addEventListener("click", async () => {
  const btn = $("cfg-maintenance");
  const next = btn.dataset.on !== "true";
  try {
    await setDoc(doc(db, "config", "main"), { maintenance: next }, { merge: true });
    await logAction(next ? "maintenance_on" : "maintenance_off");
    toast(next ? "Maintenance on" : "Maintenance off");
  } catch (e) { toast("Failed: " + e.message, true); }
});

/* ============================================================
   USERS
   ============================================================ */
function loadUsers() {
  if (unsubUsers) unsubUsers();
  unsubUsers = onSnapshot(collection(db, "users"), (snap) => {
    usersCache = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderUsers();
    updateStats();
  }, (err) => {
    console.error(err);
    setConnection(false);
  });
}

function renderUsers() {
  const filter = $("users-search").value.trim().toLowerCase();
  const tbody = $("users-tbody");
  tbody.innerHTML = "";

  const list = filter
    ? usersCache.filter((u) =>
        u.id.toLowerCase().includes(filter) ||
        (u.deviceId || "").toLowerCase().includes(filter))
    : usersCache;

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="cell-mono">No users.</td></tr>`;
    return;
  }

  list.forEach((u) => {
    const created = u.createdAt?.toDate?.() || null;
    const tr = document.createElement("tr");

    tr.innerHTML = `
      <td class="cell-mono">${u.id.slice(0, 12)}…</td>
      <td class="cell-mono">${u.deviceId ? u.deviceId.slice(0, 12) + "…" : "—"}</td>
      <td>${u.banned
        ? `<span class="badge badge--bad">Banned</span>`
        : `<span class="badge badge--ok">Active</span>`}</td>
      <td class="cell-mono">${created ? created.toLocaleDateString() : "—"}</td>
      <td></td>
    `;

    const actionsCell = tr.querySelector("td:last-child");

    if (u.banned) {
      const unbanBtn = document.createElement("button");
      unbanBtn.className = "btn btn--ghost btn--sm";
      unbanBtn.textContent = "Unban";
      unbanBtn.onclick = () => userUpdate(u.id, { banned: false, banType: null }, "unban");
      actionsCell.appendChild(unbanBtn);
    } else {
      const banBtn = document.createElement("button");
      banBtn.className = "btn btn--danger btn--sm";
      banBtn.textContent = "Ban";
      banBtn.onclick = () => userUpdate(u.id, { banned: true, banType: "perm" }, "ban");
      actionsCell.appendChild(banBtn);
    }

    const resetBtn = document.createElement("button");
    resetBtn.className = "btn btn--ghost btn--sm";
    resetBtn.textContent = "Reset";
    resetBtn.style.marginLeft = "6px";
    resetBtn.onclick = () =>
      userUpdate(u.id, { deviceId: null, resetAt: serverTimestamp() }, "reset_session");
    actionsCell.appendChild(resetBtn);

    tbody.appendChild(tr);
  });
}

async function userUpdate(uid, data, label) {
  try {
    await setDoc(doc(db, "users", uid), data, { merge: true });
    await logAction(label, uid);
    toast("Done");
  } catch (e) {
    toast("Failed: " + e.message, true);
  }
}

$("users-search").addEventListener("input", renderUsers);

/* Create user (generate access code) */
$("btn-create-user").addEventListener("click", async () => {
  try {
    const code = generateAccessCode();
    const hash = await sha256(code);

    await addDoc(collection(db, "accessCodes"), {
      hash,
      used: false,
      createdAt: serverTimestamp(),
      createdBy: auth.currentUser.uid
    });

    $("new-code-box").textContent = code;
    $("create-user-panel").hidden = false;
    await logAction("create_access_code");
    toast("Access code generated");
  } catch (e) {
    toast("Failed: " + e.message, true);
  }
});

$("btn-copy-code").addEventListener("click", async () => {
  const code = $("new-code-box").textContent;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    toast("Copied");
  } catch {
    toast("Copy failed", true);
  }
});

$("btn-close-create").addEventListener("click", () => {
  $("create-user-panel").hidden = true;
  $("new-code-box").textContent = "";
});

function generateAccessCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const buf = crypto.getRandomValues(new Uint8Array(16));
  let out = "";
  for (let i = 0; i < 16; i++) out += chars[buf[i] % chars.length];
  return out.match(/.{1,4}/g).join("-");
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/* ============================================================
   MESSAGES
   ============================================================ */
function loadMessages() {
  if (unsubMessages) unsubMessages();
  const q = query(
    collection(db, "messages"),
    orderBy("createdAt", "desc"),
    limit(300)
  );
  unsubMessages = onSnapshot(q, (snap) => {
    messagesCache = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    renderMessages();
    updateStats();
  }, (err) => {
    console.error(err);
    setConnection(false);
  });
}

function renderMessages() {
  const filter = $("messages-search").value.trim();
  const tbody = $("messages-tbody");
  tbody.innerHTML = "";

  const list = filter
    ? messagesCache.filter((m) =>
        m.id.includes(filter) ||
        (m.ciphertext || "").includes(filter) ||
        (m.senderUid || "").includes(filter))
    : messagesCache;

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="cell-mono">No messages.</td></tr>`;
    return;
  }

  list.forEach((m) => {
    const date = m.createdAt?.toDate?.() || null;
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="cell-mono">${m.id.slice(0, 8)}…</td>
      <td class="cell-mono">${(m.senderUid || "—").slice(0, 10)}…</td>
      <td class="cell-mono">${(m.ciphertext || "").slice(0, 40)}…</td>
      <td class="cell-mono">${date ? date.toLocaleString() : "—"}</td>
      <td></td>
    `;
    const actionsCell = tr.querySelector("td:last-child");
    const delBtn = document.createElement("button");
    delBtn.className = "btn btn--danger btn--sm";
    delBtn.textContent = "Delete";
    delBtn.onclick = async () => {
      try {
        await deleteDoc(doc(db, "messages", m.id));
        await logAction("delete_message", m.id);
        toast("Deleted");
      } catch (e) {
        toast("Failed: " + e.message, true);
      }
    };
    actionsCell.appendChild(delBtn);
    tbody.appendChild(tr);
  });
}

$("messages-search").addEventListener("input", renderMessages);

$("btn-clear-all").addEventListener("click", async () => {
  if (!confirm("Delete ALL messages? This cannot be undone.")) return;
  try {
    const snap = await getDocs(collection(db, "messages"));
    const batch = writeBatch(db);
    snap.forEach((d) => batch.delete(d.ref));
    await batch.commit();
    await logAction("clear_all_messages", `${snap.size} messages`);
    toast(`Deleted ${snap.size} messages`);
  } catch (e) {
    toast("Failed: " + e.message, true);
  }
});

/* ============================================================
   LOGS
   ============================================================ */
function loadLogs() {
  if (unsubLogs) unsubLogs();
  const q = query(
    collection(db, "logs"),
    orderBy("timestamp", "desc"),
    limit(100)
  );
  unsubLogs = onSnapshot(q, (snap) => {
    const logs = snap.docs.map((d) => d.data());

    // Table
    const tbody = $("logs-tbody");
    tbody.innerHTML = "";
    if (logs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="cell-mono">No activity.</td></tr>`;
    } else {
      logs.forEach((l) => {
        const t = l.timestamp?.toDate?.() || null;
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="cell-mono">${t ? t.toLocaleString() : "—"}</td>
          <td class="cell-mono">${l.adminEmail || "—"}</td>
          <td>${l.action || "—"}</td>
          <td class="cell-mono">${l.target || "—"}</td>
          <td>${l.result || "—"}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    // Overview mini
    const mini = $("overview-logs");
    mini.innerHTML = "";
    logs.slice(0, 6).forEach((l) => {
      const t = l.timestamp?.toDate?.() || null;
      const div = document.createElement("div");
      div.className = "mini-log-item";
      div.innerHTML = `
        <span>${l.action || "—"} ${l.target ? "→ " + l.target : ""}</span>
        <time>${t ? t.toLocaleString() : "—"}</time>
      `;
      mini.appendChild(div);
    });
  }, (err) => {
    console.error(err);
    setConnection(false);
  });
}

/* ============================================================
   STATS
   ============================================================ */
function updateStats() {
  $("stat-users").textContent = usersCache.length;
  $("stat-messages").textContent = messagesCache.length;
  $("stat-banned").textContent = usersCache.filter((u) => u.banned).length;
}
