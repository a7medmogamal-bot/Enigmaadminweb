import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import {
  getFirestore, collection, doc, getDoc, getDocs, setDoc, addDoc,
  onSnapshot, query, orderBy, serverTimestamp, deleteDoc, writeBatch, limit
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

/* ---- DOM ---- */
const loginScreen  = $("login-screen");
const dashboard    = $("dashboard");
const googleBtn    = $("google-signin");
const loginStatus  = $("login-status");
const sidebarEmail = $("sidebar-email");
const signoutBtn   = $("signout-btn");
const viewTitle    = $("view-title");
const connDot      = $("conn-dot");
const connText     = $("conn-text");
const toastStack   = $("toast-stack");

/* ---- State ---- */
let currentAdmin = null;
let adminPrivateKey = null;
let adminPublicJwk = null;
let usersMap = new Map();          // uid -> user data
let messagesByUser = new Map();    // uid -> array of messages
let selectedUid = null;
let userAesKeys = new Map();       // uid -> derived AES key
let unsubConfig = null;
let unsubUsers = null;
let unsubMessages = null;
let unsubLogs = null;

/* ---- Utils ---- */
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

function setConn(on) {
  connDot.className = "status-dot " + (on ? "is-on" : "is-off");
  connText.textContent = on ? "Live" : "Offline";
}

function setLoginStatus(msg, ok = false) {
  loginStatus.textContent = msg;
  loginStatus.classList.toggle("is-ok", ok);
}

function formatTime(ts) {
  if (!ts) return "";
  const d = ts.toDate ? ts.toDate() : new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function displayNameFor(uid) {
  const u = usersMap.get(uid);
  if (!u) return uid.slice(0, 8) + "…";
  if (u.displayName) return u.displayName;
  return "User " + uid.slice(0, 6);
}

/* ---- Crypto ---- */
async function generateKeyPair() {
  return crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
}
async function exportJwk(k) { return crypto.subtle.exportKey("jwk", k); }
async function importPrivJwk(jwk) {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
}
async function importPubJwk(jwk) {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
}
async function deriveAes(priv, pub) {
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
  return crypto.subtle.importKey("raw", new Uint8Array(bits), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
function bufToB64(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function b64ToBuf(b64) {
  const bin = atob(b64); const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr.buffer;
}
async function encryptText(text, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
  return { ciphertext: bufToB64(ct), iv: bufToB64(iv) };
}
async function decryptText(ctB64, ivB64, key) {
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBuf(ivB64) }, key, b64ToBuf(ctB64));
    return new TextDecoder().decode(pt);
  } catch { return null; }
}

/* ---- IndexedDB for admin keys ---- */
function openKeyDB() {
  return new Promise((res, rej) => {
    const req = indexedDB.open("enigma_admin_keys", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => res(req.result);
    req.onerror = () => rej(req.error);
  });
}
async function storeKeyPair(privJwk, pubJwk) {
  const db = await openKeyDB();
  await new Promise((res, rej) => {
    const tx = db.transaction("keys", "readwrite");
    tx.objectStore("keys").put({ privJwk, pubJwk }, "current");
    tx.oncomplete = res; tx.onerror = () => rej(tx.error);
  });
}
async function loadKeyPair() {
  const db = await openKeyDB();
  return new Promise((res, rej) => {
    const tx = db.transaction("keys", "readonly");
    const req = tx.objectStore("keys").get("current");
    req.onsuccess = () => res(req.result || null);
    req.onerror = () => rej(req.error);
  });
}

/* ---- Logging ---- */
async function logAction(action, target = "", result = "success") {
  try {
    await addDoc(collection(db, "logs"), {
      action, target, result,
      adminUid: auth.currentUser?.uid || "unknown",
      adminEmail: auth.currentUser?.email || "unknown",
      timestamp: serverTimestamp()
    });
  } catch (e) { console.error("log failed:", e); }
}

/* ============================================================
   LOGIN
   ============================================================ */
googleBtn.addEventListener("click", async () => {
  setLoginStatus("");
  googleBtn.disabled = true;
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account" });
  try {
    await signInWithPopup(auth, provider);
    setLoginStatus("Verifying…", true);
  } catch (err) {
    console.error(err);
    googleBtn.disabled = false;
    setLoginStatus("Sign-in failed. Try again.");
  }
});

signoutBtn.addEventListener("click", () => signOut(auth));

/* ============================================================
   AUTH STATE
   ============================================================ */
onAuthStateChanged(auth, async (user) => {
  if (!user) {
    loginScreen.classList.add("is-active");
    dashboard.classList.remove("is-active");
    googleBtn.disabled = false;
    return;
  }

  try {
    // Owner check: /config/main is owner-only to write,
    // so try a harmless read; rules will reject others.
    await getDoc(doc(db, "config", "main"));

    currentAdmin = user;
    sidebarEmail.textContent = user.email || "";

    // Bootstrap admin keys
    await bootstrapAdminKeys(user.uid);

    // Register owner in config + users
    await ensureOwnerRecord(user.uid);

    loginScreen.classList.remove("is-active");
    dashboard.classList.add("is-active");
    setLoginStatus("");
    setConn(true);

    startLiveData();
  } catch (err) {
    console.warn("Not authorized:", err.code || err.message);
    setLoginStatus("This account is not authorized.");
    await signOut(auth);
  }
});

async function bootstrapAdminKeys(uid) {
  let keys = await loadKeyPair();
  if (!keys) {
    const kp = await generateKeyPair();
    const privJwk = await exportJwk(kp.privateKey);
    const pubJwk  = await exportJwk(kp.publicKey);
    await storeKeyPair(privJwk, pubJwk);
    keys = { privJwk, pubJwk };
  }
  adminPrivateKey = await importPrivJwk(keys.privJwk);
  adminPublicJwk = keys.pubJwk;
}

async function ensureOwnerRecord(uid) {
  // Publish owner UID in config so users can derive the shared key
  const cfgRef = doc(db, "config", "main");
  const cfgSnap = await getDoc(cfgRef);
  const cfg = cfgSnap.exists() ? cfgSnap.data() : {};
  if (!cfgSnap.exists()) {
    await setDoc(cfgRef, {
      chatTitle: "ENIGMA",
      announcement: "",
      locked: false,
      maintenance: false,
      ownerUid: uid,
      createdAt: serverTimestamp()
    });
  } else if (cfg.ownerUid !== uid) {
    await setDoc(cfgRef, { ownerUid: uid }, { merge: true });
  }

  // Publish owner public key in users/{uid}
  const ownerRef = doc(db, "users", uid);
  const ownerSnap = await getDoc(ownerRef);
  if (!ownerSnap.exists()) {
    await setDoc(ownerRef, {
      uid,
      role: "owner",
      email: currentAdmin.email,
      publicKey: adminPublicJwk,
      createdAt: serverTimestamp()
    });
  } else if (!ownerSnap.data().publicKey) {
    await setDoc(ownerRef, { publicKey: adminPublicJwk }, { merge: true });
  }
}

/* ============================================================
   NAV
   ============================================================ */
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.view;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("is-active", b === btn));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("is-active", v.dataset.view === target));

    const titles = { inbox: "Inbox", users: "Users", config: "Configuration", logs: "Activity Log" };
    viewTitle.textContent = titles[target] || "Dashboard";
  });
});

/* ============================================================
   LIVE DATA
   ============================================================ */
function startLiveData() {
  loadConfig();
  loadUsers();
  loadAllMessages();
  loadLogs();
}

function loadConfig() {
  if (unsubConfig) unsubConfig();
  unsubConfig = onSnapshot(doc(db, "config", "main"), (snap) => {
    if (!snap.exists()) return;
    const d = snap.data();
    $("cfg-title").value = d.chatTitle || "";
    $("cfg-announcement").value = d.announcement || "";
    $("cfg-lock").dataset.on = String(!!d.locked);
    $("cfg-maintenance").dataset.on = String(!!d.maintenance);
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
    usersMap.clear();
    snap.forEach((d) => usersMap.set(d.id, d.data()));
    renderUsersTable();
    renderConvList();
  }, (err) => {
    console.error(err);
    setConn(false);
  });
}

function renderUsersTable() {
  const filter = ($("users-search").value || "").trim().toLowerCase();
  const tbody = $("users-tbody");
  tbody.innerHTML = "";

  const list = Array.from(usersMap.entries()).filter(([uid, u]) => {
    if (u.role === "owner") return false;
    if (!filter) return true;
    return uid.toLowerCase().includes(filter)
        || (u.displayName || "").toLowerCase().includes(filter);
  });

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="cell-mono">No users.</td></tr>`;
    return;
  }

  list.forEach(([uid, u]) => {
    const created = u.createdAt?.toDate?.() || null;
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${u.displayName || "—"}</td>
      <td class="cell-mono">${uid.slice(0, 12)}…</td>
      <td>${u.banned ? `<span class="badge badge--bad">Banned</span>` : `<span class="badge badge--ok">Active</span>`}</td>
      <td class="cell-mono">${created ? created.toLocaleDateString() : "—"}</td>
      <td></td>
    `;
    const actions = tr.querySelector("td:last-child");

    const openBtn = document.createElement("button");
    openBtn.className = "btn btn--ghost btn--sm";
    openBtn.textContent = "Open Chat";
    openBtn.onclick = () => openConversation(uid);
    actions.appendChild(openBtn);

    if (u.banned) {
      const unban = document.createElement("button");
      unban.className = "btn btn--ghost btn--sm";
      unban.textContent = "Unban";
      unban.style.marginLeft = "6px";
      unban.onclick = () => updateUser(uid, { banned: false, banType: null }, "unban");
      actions.appendChild(unban);
    } else {
      const ban = document.createElement("button");
      ban.className = "btn btn--danger btn--sm";
      ban.textContent = "Ban";
      ban.style.marginLeft = "6px";
      ban.onclick = () => updateUser(uid, { banned: true, banType: "perm" }, "ban");
      actions.appendChild(ban);
    }

    tbody.appendChild(tr);
  });
}

async function updateUser(uid, data, label) {
  try {
    await setDoc(doc(db, "users", uid), data, { merge: true });
    await logAction(label, uid);
    toast("Done");
  } catch (e) { toast("Failed: " + e.message, true); }
}

$("users-search").addEventListener("input", renderUsersTable);

/* ---- Create access code ---- */
$("btn-create-user").addEventListener("click", async () => {
  try {
    const code = generateAccessCode();
    const hash = await sha256Hex(code.replace(/-/g, ""));

    await setDoc(doc(db, "accessCodes", hash), {
      hash,
      used: false,
      banned: false,
      createdAt: serverTimestamp(),
      createdBy: auth.currentUser.uid
    });

    $("new-code-box").textContent = code;
    $("create-user-panel").hidden = false;
    await logAction("create_access_code");
    toast("Access code generated");
  } catch (e) { toast("Failed: " + e.message, true); }
});

$("btn-copy-code").addEventListener("click", async () => {
  const code = $("new-code-box").textContent;
  if (!code) return;
  try { await navigator.clipboard.writeText(code); toast("Copied"); }
  catch { toast("Copy failed", true); }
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

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ============================================================
   INBOX / CONVERSATIONS
   ============================================================ */
function loadAllMessages() {
  if (unsubMessages) unsubMessages();
  const q = query(
    collection(db, "messages"),
    orderBy("createdAt", "asc"),
    limit(2000)
  );
  unsubMessages = onSnapshot(q, async (snap) => {
    // Group by conversation partner (the non-owner side)
    messagesByUser.clear();
    const adminUid = currentAdmin.uid;

    snap.forEach((d) => {
      const m = { id: d.id, ...d.data() };
      const partner = m.senderUid === adminUid ? m.recipientUid : m.senderUid;
      if (!partner) return;
      if (!messagesByUser.has(partner)) messagesByUser.set(partner, []);
      messagesByUser.get(partner).push(m);
    });

    renderConvList();
    if (selectedUid) renderActiveChat();
  }, (err) => {
    console.error(err);
    setConn(false);
  });
}

function renderConvList() {
  const filter = ($("conv-search").value || "").trim().toLowerCase();
  const items = $("conv-items");
  items.innerHTML = "";

  const adminUid = currentAdmin?.uid;
  const entries = [];

  // users known to the system
  usersMap.forEach((u, uid) => {
    if (u.role === "owner") return;
    if (uid === adminUid) return;
    entries.push({ uid, u });
  });

  // include partners that appear in messages but not in usersMap
  messagesByUser.forEach((_, uid) => {
    if (!usersMap.has(uid) && uid !== adminUid) {
      entries.push({ uid, u: usersMap.get(uid) || { uid } });
    }
  });

  const filtered = entries.filter(({ uid, u }) => {
    if (!filter) return true;
    const name = (u.displayName || "").toLowerCase();
    return name.includes(filter) || uid.toLowerCase().includes(filter);
  });

  // Sort by latest message descending
  filtered.sort((a, b) => {
    const aMsgs = messagesByUser.get(a.uid) || [];
    const bMsgs = messagesByUser.get(b.uid) || [];
    const aT = aMsgs[aMsgs.length - 1]?.createdAt?.toMillis?.() || 0;
    const bT = bMsgs[bMsgs.length - 1]?.createdAt?.toMillis?.() || 0;
    return bT - aT;
  });

  if (filtered.length === 0) {
    items.innerHTML = `<div style="padding:20px;color:var(--txt-3);font-size:12px;text-align:center;">No conversations yet.</div>`;
    return;
  }

  filtered.forEach(({ uid, u }) => {
    const msgs = messagesByUser.get(uid) || [];
    const last = msgs[msgs.length - 1];
    const name = u.displayName || ("User " + uid.slice(0, 6));

    const el = document.createElement("div");
    el.className = "conv-item" + (uid === selectedUid ? " is-active" : "");
    el.innerHTML = `
      <div class="conv-avatar">${name.charAt(0).toUpperCase()}</div>
      <div class="conv-meta">
        <div class="conv-name">${name}</div>
        <div class="conv-preview">${last ? "Encrypted message" : "No messages yet"}</div>
      </div>
    `;
    el.onclick = () => openConversation(uid);
    items.appendChild(el);
  });
}

$("conv-search").addEventListener("input", renderConvList);

async function openConversation(uid) {
  selectedUid = uid;
  $("chat-empty").hidden = true;
  $("chat-active").hidden = false;

  const u = usersMap.get(uid) || {};
  const name = u.displayName || ("User " + uid.slice(0, 6));
  $("chat-avatar").textContent = name.charAt(0).toUpperCase();
  $("chat-name").textContent = name;
  $("chat-uid").textContent = uid;
  $("btn-ban").textContent = u.banned ? "Unban" : "Ban";
  $("btn-ban").className = u.banned ? "btn btn--ghost btn--sm" : "btn btn--danger btn--sm";
  $("btn-ban").onclick = () => updateUser(uid, { banned: !u.banned, banType: u.banned ? null : "perm" }, u.banned ? "unban" : "ban");

  $("btn-rename").onclick = () => openRenameDialog(uid);

  // Derive AES key for this user
  if (!userAesKeys.has(uid) && u.publicKey) {
    try {
      const pub = await importPubJwk(u.publicKey);
      const aes = await deriveAes(adminPrivateKey, pub);
      userAesKeys.set(uid, aes);
    } catch (e) {
      console.warn("derive key failed:", e);
    }
  }

  await renderActiveChat();
  renderConvList();
}

async function renderActiveChat() {
  const container = $("chat-messages");
  container.innerHTML = "";
  const msgs = (messagesByUser.get(selectedUid) || []).slice().sort((a, b) => {
    return (a.createdAt?.toMillis?.() || 0) - (b.createdAt?.toMillis?.() || 0);
  });

  if (msgs.length === 0) {
    container.innerHTML = `<div class="chat-msgs-empty">No messages yet. Say hello.</div>`;
    return;
  }

  const aes = userAesKeys.get(selectedUid);
  const adminUid = currentAdmin.uid;

  for (const m of msgs) {
    const isOut = m.senderUid === adminUid;
    const wrap = document.createElement("div");
    wrap.className = "msg " + (isOut ? "msg--out" : "msg--in");

    const bubble = document.createElement("div");
    bubble.className = "bubble";

    const text = document.createElement("span");
    let plain = null;
    if (aes) plain = await decryptText(m.ciphertext, m.iv, aes);
    text.textContent = plain !== null ? plain : "[unable to decrypt]";

    const time = document.createElement("span");
    time.className = "bubble-time";
    time.textContent = formatTime(m.createdAt);

    bubble.appendChild(text);
    bubble.appendChild(time);
    wrap.appendChild(bubble);
    container.appendChild(wrap);
  }

  requestAnimationFrame(() => {
    container.scrollTop = container.scrollHeight;
  });
}

/* ---- Chat send ---- */
$("chat-input").addEventListener("input", (e) => {
  e.target.style.height = "auto";
  e.target.style.height = Math.min(e.target.scrollHeight, 140) + "px";
});

$("chat-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!selectedUid) return;
  const input = $("chat-input");
  const text = input.value.trim();
  if (!text) return;

  const aes = userAesKeys.get(selectedUid);
  if (!aes) return toast("Cannot encrypt — user key missing.", true);

  input.value = "";
  input.style.height = "auto";

  try {
    const { ciphertext, iv } = await encryptText(text, aes);
    await addDoc(collection(db, "messages"), {
      senderUid: currentAdmin.uid,
      senderRole: "owner",
      recipientUid: selectedUid,
      ciphertext,
      iv,
      createdAt: serverTimestamp()
    });
  } catch (err) {
    console.error(err);
    toast("Failed to send: " + err.message, true);
  }
});

/* ---- Rename dialog ---- */
function openRenameDialog(uid) {
  const u = usersMap.get(uid) || {};
  $("rename-input").value = u.displayName || "";
  $("rename-overlay").hidden = false;
  $("rename-overlay").dataset.uid = uid;
  setTimeout(() => $("rename-input").focus(), 50);
}

$("rename-cancel").addEventListener("click", () => {
  $("rename-overlay").hidden = true;
});

$("rename-save").addEventListener("click", async () => {
  const uid = $("rename-overlay").dataset.uid;
  const val = $("rename-input").value.trim();
  if (!uid) return;
  try {
    await setDoc(doc(db, "users", uid), { displayName: val || null }, { merge: true });
    await logAction("rename_user", uid);
    toast("Renamed");
    $("rename-overlay").hidden = true;
    if (selectedUid === uid) {
      const u = usersMap.get(uid) || {};
      $("chat-name").textContent = u.displayName || ("User " + uid.slice(0, 6));
    }
  } catch (e) { toast("Failed: " + e.message, true); }
});

/* ============================================================
   LOGS
   ============================================================ */
function loadLogs() {
  if (unsubLogs) unsubLogs();
  const q = query(collection(db, "logs"), orderBy("timestamp", "desc"), limit(200));
  unsubLogs = onSnapshot(q, (snap) => {
    const tbody = $("logs-tbody");
    tbody.innerHTML = "";
    if (snap.empty) {
      tbody.innerHTML = `<tr><td colspan="5" class="cell-mono">No activity.</td></tr>`;
      return;
    }
    snap.forEach((d) => {
      const l = d.data();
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
  });
}
