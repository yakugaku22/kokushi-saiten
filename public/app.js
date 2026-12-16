import { initializeApp } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged,
  signInWithEmailAndPassword, createUserWithEmailAndPassword, sendPasswordResetEmail }
  from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";
import { getFirestore, doc, getDoc, setDoc, addDoc, updateDoc, getDocs, deleteDoc, collection, serverTimestamp, writeBatch, runTransaction }
  from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";
import { QMAP } from "./qmap.js";

// ▼▼▼ Firebase 設定（kokushi-saiten2）▼▼▼
const firebaseConfig = {
  apiKey: "AIzaSyAs_jXllZQIVHVlijh_gmQmn3eoDfi2nZg",
  authDomain: "kokushi-saiten2.firebaseapp.com",
  projectId: "kokushi-saiten2",
  storageBucket: "kokushi-saiten2.firebasestorage.app",
  messagingSenderId: "2804761846",
  appId: "1:2804761846:web:338dc44dc7ee87eece18d7",
  measurementId: "G-0GPTNBQPHM"
};
// ▲▲▲ ここまで ▲▲▲

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
auth.languageCode = "ja"; // パスワード再設定メールなどを日本語にする
const db = getFirestore(app);

let cryptoKey = null, currentUser = null;
let tableBuilt = false, chartInstance = null, records = [];

// 出題構成（必須の内訳は公的基準どおり）
const SUBJECTS = ["物理・化学・生物","衛生","薬理","薬剤","病態・薬物治療","法規・制度・倫理","実務"];
const KU = [["必須","hissu"],["理論","riron"],["実践","jissen"]];
const COUNTS = {
  必須: {"物理・化学・生物":15,"衛生":10,"薬理":15,"薬剤":15,"病態・薬物治療":15,"法規・制度・倫理":10,"実務":10},
  理論: {"物理・化学・生物":30,"衛生":20,"薬理":15,"薬剤":15,"病態・薬物治療":15,"法規・制度・倫理":10,"実務":0},
  実践: {"物理・化学・生物":15,"衛生":10,"薬理":10,"薬剤":10,"病態・薬物治療":10,"法規・制度・倫理":10,"実務":85},
};
// 物理・化学・生物の内訳（入力は内訳ごと、「物理・化学・生物」にはその合計を保存する）
const PCB = "物理・化学・生物", PCB_SUBS = ["物理","化学","生物"];
const SUB_COUNTS = {
  必須: {物理:5, 化学:5, 生物:5},
  理論: {物理:10, 化学:10, 生物:10},
  実践: {物理:5, 化学:5, 生物:5},
};

const views = ["loading","login","setpass","unlock","main"];
function show(name){
  for (const v of views) document.getElementById("view-"+v).classList.toggle("hidden", v !== name);
  document.getElementById("btn-menu").classList.toggle("hidden", name !== "main");
  document.body.classList.toggle("in-main", name === "main");
}
function setWho(u){
  for (const id of ["who1","who2","who3"]) document.getElementById(id).textContent = u ? u.email : "";
  const name = u ? (u.displayName || (u.email || "").split("@")[0]) : "";
  document.getElementById("welcome").textContent = name ? `${name}さん、ようこそ！` : "";
}

// ---- 暗号ユーティリティ ----
function bufToB64(buf){ return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function b64ToBuf(b64){ return Uint8Array.from(atob(b64), c => c.charCodeAt(0)); }
async function deriveKey(passphrase, saltBuf){
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name:"PBKDF2", salt:saltBuf, iterations:250000, hash:"SHA-256" }, base, { name:"AES-GCM", length:256 }, false, ["encrypt","decrypt"]);
}
async function encryptJSON(obj, key = cryptoKey){
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name:"AES-GCM", iv}, key, new TextEncoder().encode(JSON.stringify(obj)));
  return { iv: bufToB64(iv), ct: bufToB64(ct) };
}
async function decryptJSON(blob){
  const data = await crypto.subtle.decrypt({name:"AES-GCM", iv: b64ToBuf(blob.iv)}, cryptoKey, b64ToBuf(blob.ct));
  return JSON.parse(new TextDecoder().decode(data));
}
const VERIFY_TEXT = "kokushi-verify-ok";
// 端末の現地時刻での日付 YYYY-MM-DD（toISOString は UTC なので、日本だと朝9時前は前日になってしまう）
function ymd(d){ const p = n => String(n).padStart(2,"0"); return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}`; }
const todayStr = () => ymd(new Date());

// ---- 端末への鍵の記憶（IndexedDB に非抽出の CryptoKey をそのまま保存）----
function openKeyDB(){
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("kokushi-key", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function keyStore(mode, fn){
  const kdb = await openKeyDB();
  try {
    return await new Promise((resolve, reject) => {
      const tx = kdb.transaction("keys", mode);
      const req = fn(tx.objectStore("keys"));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = tx.onabort = () => reject(tx.error);
    });
  } finally { kdb.close(); }
}
const saveKey = (uid, key) => keyStore("readwrite", st => st.put(key, uid));
const loadKey = (uid) => keyStore("readonly", st => st.get(uid));
const clearKey = (uid) => keyStore("readwrite", st => st.delete(uid));
// 記憶に失敗しても（プライベートモード等）アプリ自体は続行する
async function rememberKey(uid, key){ try { await saveKey(uid, key); } catch(e){ console.warn("鍵の記憶に失敗:", e); } }

// ---- 認証 ----
onAuthStateChanged(auth, async (user) => {
  currentUser = user; cryptoKey = null; setWho(user);
  if (!user){ show("login"); return; }
  const snap = await getDoc(doc(db, "users", user.uid));
  if (currentUser !== user) return; // 待っている間にログアウト等で別ユーザーに変わった
  if (!(snap.exists() && snap.data().verifier)){ show("setpass"); return; }
  // 端末に記憶した鍵があれば、verifier で検証してから解除画面をスキップする
  let saved;
  try { saved = await loadKey(user.uid); } catch(e){ saved = undefined; }
  if (currentUser !== user) return;
  if (saved){
    cryptoKey = saved;
    let ok = false;
    try { ok = (await decryptJSON(snap.data().verifier)) === VERIFY_TEXT; } catch(e){}
    if (currentUser !== user) return;
    if (ok){ enterMain(); return; }
    cryptoKey = null;
    try { await clearKey(user.uid); } catch(e){}
    if (currentUser !== user) return;
  }
  show("unlock");
});
document.getElementById("btn-login").onclick = async () => {
  const msg = document.getElementById("login-msg"); msg.className=""; msg.textContent="";
  try { await signInWithPopup(auth, new GoogleAuthProvider()); }
  catch(e){ msg.className="msg err"; msg.textContent = "ログインに失敗しました: " + e.message; }
};

// ---- メールアドレスとパスワードでのログイン・新規登録 ----
let emailSignUp = false;
function loginMsg(text, ok){
  const msg = document.getElementById("login-msg");
  msg.className = text ? (ok ? "msg ok" : "msg err") : ""; msg.textContent = text || "";
}
function authErrorText(e){
  switch (e.code){
    case "auth/invalid-email": return "メールアドレスの形式が正しくありません。";
    case "auth/missing-password": return "パスワードを入力してください。";
    case "auth/invalid-credential":
    case "auth/wrong-password":
    case "auth/user-not-found": return "メールアドレスまたはパスワードが違います。";
    case "auth/email-already-in-use": return "このメールアドレスはすでに登録されています。以前Googleでログインしたことがある場合は、「Googleでログイン」から入ってください。";
    case "auth/weak-password": return "パスワードは6文字以上にしてください。";
    case "auth/too-many-requests": return "試行回数が多すぎます。しばらく待ってからもう一度お試しください。";
    case "auth/network-request-failed": return "通信に失敗しました。ネットワークを確認してください。";
    case "auth/operation-not-allowed": return "メールアドレスでのログインが有効になっていません。管理者に連絡してください。";
    default: return "エラーが発生しました: " + e.message;
  }
}
function setEmailMode(signUp){
  emailSignUp = signUp;
  document.getElementById("btn-email").textContent = signUp ? "新規登録する" : "メールアドレスでログイン";
  document.getElementById("btn-email-mode").innerHTML = signUp
    ? "アカウントをお持ちの方は<strong>ログイン</strong>"
    : "アカウントをお持ちでない方は<strong>新規登録</strong>";
  document.getElementById("pw-hint").classList.toggle("hidden", !signUp);
  document.getElementById("btn-reset").classList.toggle("hidden", signUp);
  document.getElementById("login-password").autocomplete = signUp ? "new-password" : "current-password";
  loginMsg("");
}
document.getElementById("btn-email-mode").onclick = () => setEmailMode(!emailSignUp);
document.getElementById("email-form").onsubmit = async (ev) => {
  ev.preventDefault();
  const email = document.getElementById("login-email").value.trim();
  const pw = document.getElementById("login-password").value;
  if (!email || !pw){ loginMsg("メールアドレスとパスワードを入力してください。"); return; }
  const btn = document.getElementById("btn-email"); btn.disabled = true; loginMsg("");
  try {
    if (emailSignUp) await createUserWithEmailAndPassword(auth, email, pw);
    else await signInWithEmailAndPassword(auth, email, pw);
    document.getElementById("login-password").value = "";
  } catch(e){ loginMsg(authErrorText(e)); }
  finally { btn.disabled = false; }
};
document.getElementById("btn-reset").onclick = async () => {
  const email = document.getElementById("login-email").value.trim();
  if (!email){ loginMsg("パスワードを再設定するメールアドレスを入力してから、もう一度押してください。"); return; }
  try {
    await sendPasswordResetEmail(auth, email);
    loginMsg(`${email} が登録されていれば、パスワード再設定用のメールを送りました。メールをご確認ください。`, true);
  } catch(e){ loginMsg(authErrorText(e)); }
};
for (const b of document.querySelectorAll(".btn-logout")) b.onclick = () => { setMenu(false); signOut(auth); };

document.getElementById("btn-setpass").onclick = async () => {
  const msg = document.getElementById("setpass-msg");
  const p1 = document.getElementById("pass1").value, p2 = document.getElementById("pass2").value;
  msg.className=""; msg.textContent="";
  if (p1.length < 8){ msg.className="msg err"; msg.textContent="8文字以上にしてください。"; return; }
  if (p1 !== p2){ msg.className="msg err"; msg.textContent="2つの入力が一致しません。"; return; }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  cryptoKey = await deriveKey(p1, salt);
  const verifier = await encryptJSON(VERIFY_TEXT);
  await setDoc(doc(db, "users", currentUser.uid), { salt: bufToB64(salt), verifier, createdAt: serverTimestamp() });
  await rememberKey(currentUser.uid, cryptoKey);
  enterMain();
};
document.getElementById("btn-unlock").onclick = async () => {
  const msg = document.getElementById("unlock-msg");
  const p = document.getElementById("pass-unlock").value; msg.className=""; msg.textContent="";
  const d = (await getDoc(doc(db, "users", currentUser.uid))).data();
  try {
    cryptoKey = await deriveKey(p, b64ToBuf(d.salt));
    if (await decryptJSON(d.verifier) !== VERIFY_TEXT) throw new Error("mismatch");
  } catch(e){ cryptoKey = null; msg.className="msg err"; msg.textContent="パスフレーズが違います。"; return; }
  await rememberKey(currentUser.uid, cryptoKey);
  enterMain();
};

// ---- パスフレーズを忘れた場合のリセット（記録はすべて消える）----
document.getElementById("btn-forgot").onclick = async () => {
  const msg = document.getElementById("forgot-msg"); msg.className=""; msg.textContent="";
  if (!confirm("パスフレーズを忘れた場合は、データを消して作り直すしかありません。\n\n古い記録はすべて完全に削除され、復元できません。\n本当に続けますか？")) return;
  const typed = prompt("確認のため「削除」と入力してください。");
  if (typed === null) return;
  if (typed.trim() !== "削除"){ msg.className="msg err"; msg.textContent="入力が一致しなかったため中止しました。"; return; }
  const uid = currentUser.uid;
  try {
    for (const name of ["records","logs"]){
      const snap = await getDocs(collection(db,"users",uid,name));
      for (let i = 0; i < snap.docs.length; i += 450){
        const batch = writeBatch(db);
        for (const dd of snap.docs.slice(i, i + 450)) batch.delete(dd.ref);
        await batch.commit();
      }
    }
    await deleteDoc(doc(db,"users",uid)); // salt / verifier を削除
    try { await clearKey(uid); } catch(e){}
    cryptoKey = null; records = []; allRecords = []; drafts = []; allDrafts = []; logMonths = {};
    for (const id of ["pass1","pass2","pass-unlock"]) document.getElementById(id).value = "";
    const sm = document.getElementById("setpass-msg");
    sm.className="msg ok"; sm.textContent="古いデータを削除しました。新しいパスフレーズを設定してください。";
    show("setpass");
  } catch(e){ msg.className="msg err"; msg.textContent="削除に失敗しました: " + e.message; }
};

// ---- パスフレーズを変更（記録は新しい鍵で暗号化し直す）----
document.getElementById("btn-changepass").onclick = async () => {
  const msg = document.getElementById("changepass-msg"), btn = document.getElementById("btn-changepass");
  const p1 = document.getElementById("newpass1").value, p2 = document.getElementById("newpass2").value;
  msg.className=""; msg.textContent="";
  if (p1.length < 8){ msg.className="msg err"; msg.textContent="8文字以上にしてください。"; return; }
  if (p1 !== p2){ msg.className="msg err"; msg.textContent="2つの入力が一致しません。"; return; }
  if (!confirm("パスフレーズを変更します。よろしいですか？")) return;
  const uid = currentUser.uid;
  btn.disabled = true; msg.className="msg"; msg.textContent="暗号化し直しています…";
  try {
    // 1) 全記録を今の鍵で復号（1件でも失敗したら何も書き込まずに中断）
    const plain = []; let nRecords = 0;
    for (const name of ["records","logs"]){
      const snap = await getDocs(collection(db,"users",uid,name));
      for (const dd of snap.docs){
        try { plain.push({ ref: dd.ref, data: await decryptJSON(dd.data().payload) }); }
        catch(e){ throw new Error("復号できない" + (name === "logs" ? "カレンダーのデータ" : "記録") + "があったため中止しました（ID: " + dd.id + "）"); }
      }
      if (name === "records") nRecords = snap.docs.length;
    }
    // 2) 新しい salt と鍵で、すべてメモリ上で暗号化し直す
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const newKey = await deriveKey(p1, salt);
    const verifier = await encryptJSON(VERIFY_TEXT, newKey);
    const batch = writeBatch(db);
    if (plain.length + 1 > 500) throw new Error("記録が多すぎて一括で変更できません。");
    for (const r of plain) batch.update(r.ref, { payload: await encryptJSON(r.data, newKey) });
    batch.set(doc(db,"users",uid), { salt: bufToB64(salt), verifier }, { merge: true });
    // 3) 記録と salt/verifier を1回でまとめて書き込む（全部成功するか、何も変わらないか）
    await batch.commit();
    cryptoKey = newKey;
    await rememberKey(uid, newKey);
    document.getElementById("newpass1").value = ""; document.getElementById("newpass2").value = "";
    msg.className="msg ok"; msg.textContent = `パスフレーズを変更しました（${nRecords}件の記録とカレンダーを暗号化し直しました）。`;
    loadRecords(); loadLogs();
  } catch(e){
    msg.className="msg err"; msg.textContent = "変更できませんでした。元のパスフレーズのままです: " + e.message;
  } finally { btn.disabled = false; }
};

// ---- ハンバーガーメニュー ----
const PAGES = { home:"ホーム", input:"採点を記録する", chart:"成績の推移", list:"記録一覧", calendar:"学習カレンダー", pass:"パスフレーズを変更" };
const drawer = document.getElementById("drawer"), overlay = document.getElementById("drawer-overlay"), menuBtn = document.getElementById("btn-menu");
function setMenu(open){
  document.body.classList.toggle("menu-open", open);
  menuBtn.setAttribute("aria-expanded", open); drawer.setAttribute("aria-hidden", !open);
}
menuBtn.onclick = () => setMenu(!document.body.classList.contains("menu-open"));
overlay.onclick = () => setMenu(false);
document.addEventListener("keydown", e => { if (e.key === "Escape") setMenu(false); });
function showPage(name){
  for (const k of Object.keys(PAGES)) document.getElementById("page-"+k).classList.toggle("hidden", k !== name);
  for (const b of document.querySelectorAll(".nav-item")) b.classList.toggle("active", b.dataset.page === name);
  if (name === "chart"){ if (chartInstance) chartInstance.resize(); renderSubject(); }
  if (name === "calendar") renderCalendar();
  setMenu(false); window.scrollTo(0,0);
}
for (const b of document.querySelectorAll(".nav-item")) b.onclick = () => showPage(b.dataset.page);
// 左上のアイコンを押すとホーム（過去問／模擬試験の選択）へ。ログイン前などメイン画面以外では何もしない
document.getElementById("btn-brand").onclick = () => { if (document.body.classList.contains("in-main")) showPage("home"); };

// ---- メイン画面 ----
function enterMain(){ editing = null; formDirty = false; roundSel.dataset.mode = ""; setMode(null); show("main"); showPage("home"); initMain(); }

// ---- 記録の種類（過去問 / 模擬試験）----
const MODES = {
  kako:  { label:"過去問の採点記録", otherLabel:"その他の年度", placeholder:"例：第98回", what:"回次",
           options: Array.from({length: 11}, (_, i) => `第${112 - i}回`) },
  moshi: { label:"模擬試験の記録", otherLabel:"その他の模擬試験", placeholder:"例：第6回国家試験対策模擬試験", what:"模擬試験",
           options: ["第1回国家試験対策模擬試験","第2回国家試験対策模擬試験①","第2回国家試験対策模擬試験②",
                     "第3回国家試験対策模擬試験","第4回国家試験対策模擬試験","第5回国家試験対策模擬試験"] },
};
let mode = null, allRecords = [], allDrafts = [], drafts = [];
const kindOf = r => r.kind === "moshi" ? "moshi" : "kako"; // kind のない古い記録は過去問扱い
function setMode(m){
  if (m !== mode){ editing = null; formDirty = false; formGen++; clearTimeout(autoTimer); }
  mode = m;
  document.body.classList.toggle("has-mode", !!m);
  const label = m ? MODES[m].label : "";
  document.getElementById("drawer-mode").textContent = label;
  for (const el of document.querySelectorAll(".mode-chip")) el.textContent = label;
  if (!m) return;
  const changed = roundSel.dataset.mode !== m;
  if (changed){ buildRoundOptions(); roundSel.dataset.mode = m; if (tableBuilt) resetForm(); }
  records = allRecords.filter(r => kindOf(r) === m);
  drafts = allDrafts.filter(r => kindOf(r) === m);
  renderChart(); renderList();
}
for (const b of document.querySelectorAll(".home-card")) b.onclick = () => {
  if (b.dataset.mode !== mode && formDirty
      && !confirm("入力中の内容がまだ保存されていません。\n記録の種類を切り替えると、入力中の内容は消えます。よろしいですか？\n（残したい場合は「キャンセル」を押して「一時保存」してください）")) return;
  setMode(b.dataset.mode); showPage("input");
};
function initMain(){
  if (!tableBuilt){
    buildTable(); tableBuilt = true; initQ();
    document.getElementById("score-body").addEventListener("input", updateLiveJudge);
    document.getElementById("in-target").addEventListener("input", updateLiveJudge);
    document.getElementById("in-kinshi").addEventListener("input", updateLiveJudge);
    document.getElementById("btn-save").onclick = () => saveRecord(false);
    document.getElementById("btn-draft").onclick = () => saveRecord(true);
    // アプリを切り替える・画面を閉じるときは、待たずにすぐ自動で一時保存する
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") autoSaveNow(); });
    document.getElementById("btn-cancel-edit").onclick = () => {
      if (formDirty && !confirm("編集中の変更はまだ保存されていません。破棄して新しい入力に切り替えますか？")) return;
      editing = null; resetForm(); clearSaveMsg();
    };
    for (const id of ["in-round-sel","in-round","in-date","in-target","in-kinshi"])
      document.getElementById(id).addEventListener("input", () => { markDirty(); });
    document.getElementById("score-body").addEventListener("input", () => { markDirty(); });
    // 未保存の入力があるときは、ページを閉じる前に確認する
    window.addEventListener("beforeunload", e => { if (formDirty || saveRunning){ e.preventDefault(); e.returnValue = ""; } });
  }
  const d = document.getElementById("in-date"); if (!d.value) d.value = todayStr();
  updateLiveJudge();
  Promise.all([loadRecords(), loadLogs()]).then(backfillDrafts).catch(e => console.warn("カレンダーへの反映に失敗:", e));
}
function buildTable(){
  const input = (id, q) => q === 0 ? '<td class="muted">—</td>'
    : `<td><input type="number" id="${id}" min="0" max="${q}" placeholder="0"><span class="den">/${q}</span></td>`;
  const row = (s, i) => {
    if (s !== PCB) return `<tr><th class="subj">${s}</th>${KU.map(([ja,lat]) => input(`sc_${lat}_${i}`, COUNTS[ja][s])).join("")}</tr>`;
    const head = `<tr class="group-row"><th class="subj">${s}<span class="auto">自動合計</span></th>`
      + KU.map(([ja,lat]) => `<td><span id="sum_${lat}">0</span><span class="den">/${COUNTS[ja][s]}</span></td>`).join("") + "</tr>";
    return head + PCB_SUBS.map((sub, k) =>
      `<tr class="sub-row"><th class="subj">└ ${sub}</th>${KU.map(([ja,lat]) => input(`sc_${lat}_pcb${k}`, SUB_COUNTS[ja][sub])).join("")}</tr>`).join("");
  };
  document.getElementById("score-body").innerHTML = SUBJECTS.map(row).join("")
    + `<tr class="total-row"><th>計</th><td>90</td><td>105</td><td>150</td></tr>`;
}
function num(id, def){ const v = parseFloat(document.getElementById(id).value); return isNaN(v) ? def : v; }
function readScores(){
  if (inputMode === "q") return qCompute().scores;
  const scores = {必須:{},理論:{},実践:{}};
  const val = (id, q) => { const v = parseInt(document.getElementById(id).value || "0", 10); return isNaN(v) ? 0 : Math.max(0, Math.min(v, q)); };
  for (const [kuJa,kuLat] of KU) for (let i=0;i<SUBJECTS.length;i++){
    if (SUBJECTS[i] === PCB){
      let sum = 0;
      PCB_SUBS.forEach((sub, k) => { const v = val(`sc_${kuLat}_pcb${k}`, SUB_COUNTS[kuJa][sub]); scores[kuJa][sub] = v; sum += v; });
      scores[kuJa][PCB] = sum; continue;
    }
    const q = COUNTS[kuJa][SUBJECTS[i]];
    if (q === 0){ scores[kuJa][SUBJECTS[i]] = 0; continue; }
    const v = parseInt(document.getElementById(`sc_${kuLat}_${i}`).value || "0", 10);
    scores[kuJa][SUBJECTS[i]] = isNaN(v) ? 0 : Math.max(0, Math.min(v, q));
  }
  return scores;
}
function judge(scores, targetPct, kinshi){
  scores = { 必須:{}, 理論:{}, 実践:{}, ...(scores || {}) };
  let totalCorrect=0, totalQ=0;
  for (const ku of ["必須","理論","実践"]) for (const s of SUBJECTS){ totalCorrect += scores[ku][s]||0; totalQ += COUNTS[ku][s]; }
  const totalPct = totalCorrect/totalQ*100;
  let hisCorrect=0, hisQ=0; const subjectFail=[];
  for (const s of SUBJECTS){ const c = scores.必須[s]||0, q = COUNTS.必須[s]; hisCorrect+=c; hisQ+=q; if (c < Math.ceil(q*0.3)) subjectFail.push(s); }
  const hisPct = hisCorrect/hisQ*100;
  const hisOverall = hisCorrect >= Math.ceil(hisQ*0.7);
  const hisPass = hisOverall && subjectFail.length===0;
  const totalPass = totalPct >= targetPct;
  const kinshiPass = (kinshi||0) <= 2;
  return { totalCorrect,totalQ,totalPct,hisCorrect,hisQ,hisPct,hisOverall,subjectFail,hisPass,totalPass,kinshiPass, pass: hisPass && totalPass && kinshiPass };
}
function updateLiveJudge(){
  const sc = readScores();
  for (const [ja,lat] of KU) document.getElementById("sum_"+lat).textContent = sc[ja][PCB];
  const j = judge(sc, num("in-target",65), num("in-kinshi",0));
  const target = num("in-target",65), kinshi = num("in-kinshi",0);
  const badge = j.pass ? '<span class="badge pass">合格ライン到達</span>' : '<span class="badge fail">まだ届いていません</span>';
  document.getElementById("live-judge").innerHTML = `
    ${badge}
    <p class="note">※合否は全345問を解いた前提の判定です。一部だけ解いた回は、下の一覧の得点を目安にしてください。</p>`;
  renderCutoff(sc, j, target, kinshi);
}
// 足切り・合格ラインの一覧（開閉式）
function renderCutoff(sc, j, target, kinshi){
  const mark = ok => ok ? '<span class="ok">クリア</span>' : '<span class="ng">未達</span>';
  const rows = SUBJECTS.map(s => {
    const q = COUNTS.必須[s], line = Math.ceil(q*0.3), c = sc.必須[s]||0;
    return `<tr><th class="subj">${s}</th><td>${q}問</td><td>${line}問以上</td><td>${c}問</td><td>${mark(c >= line)}</td></tr>`;
  }).join("");
  const hisLine = Math.ceil(j.hisQ*0.7), totalLine = Math.ceil(j.totalQ*target/100);
  document.getElementById("cutoff-body").innerHTML = `
    <div class="table-wrap"><table class="cutoff-table">
      <thead><tr><th>基準</th><th>問題数</th><th>ライン</th><th>あなた</th><th>判定</th></tr></thead>
      <tbody>
        <tr class="group-row"><th colspan="5">必須問題の科目別足切り（各科目30％以上）</th></tr>
        ${rows}
        <tr class="group-row"><th colspan="5">全体の基準</th></tr>
        <tr><th class="subj">必須問題 全体（70％以上）</th><td>${j.hisQ}問</td><td>${hisLine}問以上</td><td>${j.hisCorrect}問（${j.hisPct.toFixed(1)}％）</td><td>${mark(j.hisOverall)}</td></tr>
        <tr><th class="subj">総得点（目標${target}％）</th><td>${j.totalQ}問</td><td>${totalLine}問以上</td><td>${j.totalCorrect}問（${j.totalPct.toFixed(1)}％）</td><td>${mark(j.totalPass)}</td></tr>
        <tr><th class="subj">禁忌肢</th><td>—</td><td>2問以下</td><td>${kinshi}問</td><td>${mark(j.kinshiPass)}</td></tr>
      </tbody>
    </table></div>
    <p class="note">※総得点の合格ラインは実際の試験では回ごとに変わります（平均点と標準偏差による相対基準）。ここでは上で入力した「合格目標ライン」で計算しています。</p>`;
}
// ---- 回次の選択（記録の種類ごとの選択肢＋その他）----
const ROUND_OTHER = "__other__";
const roundSel = document.getElementById("in-round-sel"), roundText = document.getElementById("in-round");
function buildRoundOptions(){
  const m = MODES[mode];
  roundSel.innerHTML = '<option value="">選択してください</option>'
    + m.options.map(o => `<option>${esc(o)}</option>`).join("")
    + `<option value="${ROUND_OTHER}">${esc(m.otherLabel)}</option>`;
  roundText.placeholder = m.placeholder; roundText.value = ""; roundText.classList.add("hidden");
  roundSel.closest("div").querySelector("label").textContent = m.what;
}
roundSel.addEventListener("change", () => {
  const other = roundSel.value === ROUND_OTHER;
  roundText.classList.toggle("hidden", !other);
  if (other) roundText.focus();
});
function getRound(){
  return roundSel.value === ROUND_OTHER ? roundText.value.trim() : roundSel.value;
}
// ---- 周回（同じ回を何周目に解いたか）----
// 新しく記録するときは、同じ種類・同じ回の記録（一時保存も含む）の最大の周回＋1を自動で入れる。入力欄で自由に変更できる
// lap のない古い記録は、記録日の順に 1周目・2周目… と数えて表示する（保存し直すとその値が記録される）
const lapInput = document.getElementById("in-lap");
let lapTouched = false;
const lapOf = r => r.lap || 1;
const lapText = r => r.round ? `${lapOf(r)}周目` : "";
const roundWithLap = r => r.round ? `${r.round}（${lapOf(r)}周目）` : "";
function assignLaps(){
  const groups = {};
  for (const r of [...allRecords, ...allDrafts]) if (r.round) (groups[kindOf(r) + "|" + r.round] ||= []).push(r);
  for (const list of Object.values(groups)){
    const used = new Set(list.filter(r => Number.isInteger(r.lap) && r.lap > 0).map(r => r.lap));
    let n = 1;
    list.filter(r => !(Number.isInteger(r.lap) && r.lap > 0))
      .sort((a,b) => (a.draft ? 1 : 0) - (b.draft ? 1 : 0) || (a.date||"").localeCompare(b.date||"") || (a.savedAt||"").localeCompare(b.savedAt||""))
      .forEach(r => { while (used.has(n)) n++; r.lap = n; r.lapAuto = true; used.add(n); });
  }
}
function nextLap(round){
  if (!round) return null;
  let max = 0;
  for (const r of [...allRecords, ...allDrafts])
    if (kindOf(r) === mode && r.round === round && !(editing && r.id === editing.id)) max = Math.max(max, lapOf(r));
  return max + 1;
}
function updateLapHint(){
  const round = getRound(), hint = document.getElementById("lap-hint");
  if (!round){ hint.textContent = "回次を選ぶと、何周目かが自動で入ります。"; return; }
  if (editing && !editing.draft && editing.round === round){ hint.textContent = "数字を変えて保存すると、この記録の周回を直せます。"; return; }
  const auto = nextLap(round), v = parseInt(lapInput.value, 10);
  const done = auto - 1;
  hint.textContent = (done ? `${round}はこれまでに${done}周分の記録があります。` : `${round}の記録はまだありません。`)
    + (v && v !== auto && !(editing && !editing.draft) ? `（自動なら${auto}周目）` : "");
}
// 周回を自動で入れる（手で変えた後は、回次を選び直したときだけ入れ直す）
function autoLap(){
  if (!lapTouched){ const n = nextLap(getRound()); lapInput.value = n ?? ""; }
  updateLapHint();
}
function readLap(){
  const v = parseInt(lapInput.value, 10);
  return Number.isInteger(v) && v > 0 ? Math.min(v, 99) : nextLap(getRound());
}
lapInput.addEventListener("input", () => { lapTouched = lapInput.value.trim() !== ""; markDirty(); updateLapHint(); if (inputMode === "q" && qSubj) renderQGrid(); });
const onRoundLap = () => { lapTouched = false; autoLap(); };
roundSel.addEventListener("change", onRoundLap);
roundText.addEventListener("input", onRoundLap);
// ---- 1問ずつ〇×で入力（問題番号→科目の対応表から科目別の点数を自動計算）----
// qsubj：1文字が1問。X=物理・化学・生物（内訳未設定）P=物理 C=化学 I=生物 E=衛生 Y=薬理 Z=薬剤 B=病態 H=法規 J=実務
// answers：1文字が1問。1=〇 0=× -=未入力
const QN = 345, QSEC = [["必須",1,90],["理論",91,195],["実践",196,345]];
const QCODE = {
  X:{ s:PCB, short:"物化生" }, P:{ s:PCB, sub:"物理", short:"物理" }, C:{ s:PCB, sub:"化学", short:"化学" }, I:{ s:PCB, sub:"生物", short:"生物" },
  E:{ s:"衛生", short:"衛生" }, Y:{ s:"薬理", short:"薬理" }, Z:{ s:"薬剤", short:"薬剤" },
  B:{ s:"病態・薬物治療", short:"病態" }, H:{ s:"法規・制度・倫理", short:"法規" }, J:{ s:"実務", short:"実務" },
};
const QOPTS = [["X","物化生(未)"],["P","物理"],["C","化学"],["I","生物"],["E","衛生"],["Y","薬理"],["Z","薬剤"],["B","病態"],["H","法規"],["J","実務"]];
const QFALLBACK = Object.keys(QMAP)[0]; // 対応表のない回（模試など）は、いちばん新しい回の並びを仮に使う
const EMPTY_ANS = "-".repeat(QN);
let inputMode = "score", qAns = EMPTY_ANS.split(""), qSubj = null, qSubjFrom = "", qSubjTouched = false, qSec = 0;
const kuOf = n => n <= 90 ? "必須" : n <= 195 ? "理論" : "実践";

// その回の科目の並び：前に同じ回を保存していればその設定（物化生の内訳込み）→ 対応表 → 仮の並び
function baseQSubj(round){
  if (round){
    const prev = [...allRecords, ...allDrafts]
      .filter(r => kindOf(r) === mode && r.round === round && typeof r.qsubj === "string" && r.qsubj.length === QN && !(editing && r.id === editing.id))
      .sort((a,b) => (b.savedAt||"").localeCompare(a.savedAt||""))[0];
    if (prev) return { subj: prev.qsubj, from: "prev" };
    if (QMAP[round]) return { subj: QMAP[round], from: "map" };
  }
  return { subj: QMAP[QFALLBACK], from: round ? "fallback" : "none" };
}
function loadQSubj(){
  const b = baseQSubj(getRound());
  qSubj = b.subj.split(""); qSubjFrom = b.from; qSubjTouched = false;
}
function qCompute(){
  const scores = {必須:{},理論:{},実践:{}}, counts = {必須:{},理論:{},実践:{}}, touched = {必須:{},理論:{},実践:{}};
  for (const [ku] of KU){ for (const s of [...SUBJECTS, ...PCB_SUBS]){ scores[ku][s] = 0; counts[ku][s] = 0; } }
  let unsetPcb = 0;
  for (let n = 1; n <= QN; n++){
    const ku = kuOf(n), c = QCODE[qSubj[n-1]] || QCODE.X, a = qAns[n-1], ok = a === "1" ? 1 : 0;
    scores[ku][c.s] += ok; counts[ku][c.s]++;
    if (a !== "-") touched[ku][c.s] = true;
    if (c.sub){ scores[ku][c.sub] += ok; counts[ku][c.sub]++; if (a !== "-") touched[ku][c.sub] = true; }
    else if (c.s === PCB) unsetPcb++;
  }
  return { scores, counts, touched, unsetPcb };
}
// 計算した点数を下の表に書き込む（表は読み取り専用になる。カレンダーの記録もこの表から作られる）
function qApply(){
  const { scores, counts, touched, unsetPcb } = qCompute();
  for (const [ja,lat] of KU){
    SUBJECTS.forEach((s, i) => { if (s === PCB) return; const el = document.getElementById(`sc_${lat}_${i}`); if (el) el.value = touched[ja][s] ? scores[ja][s] : ""; });
    PCB_SUBS.forEach((sub, k) => { const el = document.getElementById(`sc_${lat}_pcb${k}`); if (el) el.value = touched[ja][sub] ? scores[ja][sub] : ""; });
  }
  // 区分ごとの入力状況
  QSEC.forEach(([, a, b], i) => {
    let done = 0; for (let n = a; n <= b; n++) if (qAns[n-1] !== "-") done++;
    document.getElementById("q-tab-" + i).textContent = `${done}/${b - a + 1}`;
  });
  // 注意：物化生の内訳が未設定の問題、科目ごとの問題数が本来と違うとき
  const warns = [];
  if (unsetPcb) warns.push(`物理・化学・生物の内訳がまだ決まっていない問題が${unsetPcb}問あります。「科目を編集」で物理・化学・生物のどれかを選んでください（未設定の問題は、物理・化学・生物の合計にだけ入ります）。`);
  const diff = [];
  for (const [ku] of KU){
    for (const s of SUBJECTS) if (counts[ku][s] !== COUNTS[ku][s]) diff.push(`${ku}の${s}：${counts[ku][s]}問（本来は${COUNTS[ku][s]}問）`);
    if (!unsetPcb) for (const sub of PCB_SUBS) if (counts[ku][sub] !== SUB_COUNTS[ku][sub]) diff.push(`${ku}の${sub}：${counts[ku][sub]}問（この表では${SUB_COUNTS[ku][sub]}問として計算）`);
  }
  if (diff.length) warns.push("科目ごとの問題数が合っていません。科目の設定を確認してください。<br>" + diff.map(esc).join("<br>"));
  const w = document.getElementById("q-warn");
  w.innerHTML = warns.map(x => `<p>${x}</p>`).join(""); w.classList.toggle("hidden", !warns.length);
  const info = document.getElementById("q-info");
  const msg = {
    map: `${esc(getRound())}の科目の並びを、厚生労働省の問題冊子から入れてあります。`,
    prev: `前に保存した${esc(getRound())}の科目設定（物理・化学・生物の内訳を含む）を使っています。`,
    fallback: `この回の科目の並びはアプリに入っていないので、${esc(QFALLBACK)}の並びを仮に入れています。実際の問題に合わせて「科目を編集」で直してください（直した内容は保存すると、次に同じ回を入力するときにも使われます）。`,
    none: `${esc(MODES[mode]?.what || "回次")}を選ぶと、その回の科目の並びが入ります。`,
    saved: "この記録に保存した科目設定を使っています。",
  }[qSubjFrom] || "";
  info.innerHTML = qSubjTouched ? "科目の設定を変更しています。保存すると、次に同じ回を入力するときもこの設定が使われます。" : msg;
  info.classList.toggle("hidden", !info.innerHTML);
}
// ---- 同じ回の前の周の〇×から、問題ごとに何回間違えたかを数える ----
// 対象：同じ種類・同じ回で、今入力している周より前の周の記録のうち、1問ずつ〇×で入力して保存したもの
// （一時保存と、いま編集中の記録そのものは除く）。今回付けた〇×は数えない
function qHistory(){
  const round = getRound(), lap = readLap();
  if (!round || !mode || !lap) return null;
  const recs = allRecords.filter(r => kindOf(r) === mode && r.round === round && lapOf(r) < lap && r.inputMode === "q"
    && typeof r.answers === "string" && r.answers.length === QN && !(editing && r.id === editing.id));
  if (!recs.length) return null;
  const miss = Array.from({ length: QN }, () => []);
  for (const r of recs) for (let i = 0; i < QN; i++) if (r.answers[i] === "0") miss[i].push(lapOf(r));
  for (const m of miss) m.sort((x, y) => x - y);
  return { miss };
}
function renderQGrid(){
  const [, a, b] = QSEC[qSec], edit = document.getElementById("q-edit").checked;
  const mark = { "1":"〇", "0":"×", "-":"" }, cls = { "1":"ok", "0":"ng", "-":"none" };
  const hist = qHistory();
  let h = "";
  for (let n = a; n <= b; n++){
    const code = qSubj[n-1], c = QCODE[code] || QCODE.X, st = qAns[n-1];
    const laps = hist ? hist.miss[n-1] : [], miss = laps.length;
    const missText = miss ? `前の周で${miss}回×（${laps.map(l => `${l}周目`).join("・")}）` : "";
    const missTag = miss ? `<span class="q-miss m-${Math.min(miss, 3)}" title="${missText}">×${miss}</span>` : "";
    const tag = edit
      ? `<select class="q-sel" data-n="${n}" aria-label="問${n}の科目">${QOPTS.map(([v,l]) => `<option value="${v}"${v === code ? " selected" : ""}>${l}</option>`).join("")}</select>`
      : `<span class="q-subj s-${code}">${c.short}</span>`;
    h += `<div class="q-cell st-${cls[st]}${code === "X" ? " unset" : ""}" data-n="${n}"${edit ? "" : ` role="button" tabindex="0" aria-label="問${n} ${c.short} ${mark[st] || "未入力"}${miss ? ` ${missText}` : ""}"`}>`
      + `${missTag}<span class="q-num">${n}</span><span class="q-mark">${mark[st]}</span>${tag}</div>`;
  }
  const g = document.getElementById("q-grid");
  g.innerHTML = h; g.classList.toggle("editing", edit);
}
function qRefresh(){ renderQGrid(); qApply(); updateLiveJudge(); }
function setInputMode(m){
  inputMode = m;
  for (const b of document.querySelectorAll(".seg [data-im]")) b.classList.toggle("active", b.dataset.im === m);
  document.getElementById("q-panel").classList.toggle("hidden", m !== "q");
  document.querySelectorAll("#score-body input").forEach(el => el.readOnly = m === "q");
  document.getElementById("score-table").classList.toggle("readonly", m === "q");
  if (m === "q"){ if (!qSubj) loadQSubj(); qRefresh(); } else updateLiveJudge();
}
function initQ(){
  for (const b of document.querySelectorAll(".seg [data-im]")) b.onclick = () => {
    const m = b.dataset.im; if (m === inputMode) return;
    if (m === "q"){
      const has = [...document.querySelectorAll("#score-body input")].some(el => el.value.trim() !== "");
      if (has && !confirm("1問ずつの入力に切り替えると、表に入力した点数は〇×から計算し直した点数に置き換わります。よろしいですか？")) return;
      qAns = EMPTY_ANS.split(""); loadQSubj();
    } else {
      if (qAns.some(a => a !== "-") && !confirm("科目ごとの点数の入力に切り替えると、1問ずつの〇×は消えて、今の点数だけが表に残ります。よろしいですか？")) return;
      qAns = EMPTY_ANS.split(""); qSubj = null;
    }
    markDirty(); setInputMode(m);
  };
  for (const b of document.querySelectorAll(".q-tabs [data-sec]")) b.onclick = () => {
    qSec = +b.dataset.sec;
    for (const x of document.querySelectorAll(".q-tabs [data-sec]")) x.classList.toggle("active", x === b);
    renderQGrid();
  };
  const grid = document.getElementById("q-grid");
  const cycle = cell => {
    const n = +cell.dataset.n, next = { "-":"1", "1":"0", "0":"-" };
    qAns[n-1] = next[qAns[n-1]]; markDirty(); qRefresh();
    grid.querySelector(`.q-cell[data-n="${n}"]`)?.focus();
  };
  grid.addEventListener("click", e => {
    if (document.getElementById("q-edit").checked) return;
    const cell = e.target.closest(".q-cell"); if (cell) cycle(cell);
  });
  grid.addEventListener("keydown", e => {
    if ((e.key === "Enter" || e.key === " ") && e.target.classList.contains("q-cell")){ e.preventDefault(); cycle(e.target); }
  });
  grid.addEventListener("change", e => {
    if (!e.target.classList.contains("q-sel")) return;
    const n = +e.target.dataset.n; qSubj[n-1] = e.target.value; qSubjTouched = true; markDirty();
    e.target.closest(".q-cell").classList.toggle("unset", e.target.value === "X");
    qApply(); updateLiveJudge();
  });
  document.getElementById("q-edit").onchange = renderQGrid;
  const fill = v => { const [, a, b] = QSEC[qSec]; for (let n = a; n <= b; n++) if (v === "-" || qAns[n-1] === "-") qAns[n-1] = v; markDirty(); qRefresh(); };
  document.getElementById("q-fill-ok").onclick = () => fill("1");
  document.getElementById("q-fill-ng").onclick = () => fill("0");
  document.getElementById("q-clear").onclick = () => { if (confirm(`${QSEC[qSec][0]}の〇×をすべて未入力に戻しますか？`)) fill("-"); };
  // 回次を変えたら、その回の科目の並びに入れ替える
  const onRound = () => {
    if (inputMode !== "q") return;
    if (qSubjTouched && !confirm("変更した科目の設定を、選んだ回の並びに入れ替えますか？\n（「キャンセル」で今の設定のまま）")){ renderQGrid(); qApply(); return; }
    loadQSubj(); qRefresh();
  };
  roundSel.addEventListener("change", onRound);
  roundText.addEventListener("change", onRound);
}
// ---- 編集・一時保存 ----
// editing: 編集中の記録 { id, draft, round, date }（新規入力のときは null）
let editing = null, formDirty = false;
function clearSaveMsg(){ const m = document.getElementById("save-msg"); m.className=""; m.textContent=""; }
// ---- 自動の一時保存 ----
// 入力が止まって少したったら、自動で一時保存する（保存済みの記録を編集中のときは除く。完成の保存は今まで通り手動）
const AUTO_SAVE_MS = 3000;
let formGen = 0; // 新しい入力に切り替える・別の記録を開くたびに増える（保存中に別の内容へ切り替わったかの判定用）
let changeSeq = 0, autoTimer = null, saveChain = Promise.resolve(), saveRunning = false;
function markDirty(){ formDirty = true; changeSeq++; scheduleAutoSave(); }
function scheduleAutoSave(){ clearTimeout(autoTimer); autoTimer = setTimeout(autoSaveNow, AUTO_SAVE_MS); }
function hasContent(){
  return !!getRound() || qAns.some(a => a !== "-") || [...document.querySelectorAll("#score-body input")].some(el => el.value.trim() !== "");
}
const canAutoSave = () => !!(mode && currentUser && cryptoKey && formDirty && !(editing && !editing.draft) && hasContent());
function autoSaveNow(){
  clearTimeout(autoTimer); autoTimer = null;
  if (canAutoSave()) saveRecord(true, true);
}
function setAutoStatus(text, err){
  const el = document.getElementById("autosave-status");
  el.textContent = text; el.classList.toggle("err", !!err);
}
function setRound(v){
  v = v || "";
  if (!v){ roundSel.value = ""; roundText.value = ""; roundText.classList.add("hidden"); return; }
  if (MODES[mode].options.includes(v)){ roundSel.value = v; roundText.value = ""; roundText.classList.add("hidden"); }
  else { roundSel.value = ROUND_OTHER; roundText.value = v; roundText.classList.remove("hidden"); }
}
function updateEditUI(){
  const banner = document.getElementById("edit-banner"), save = document.getElementById("btn-save"), draft = document.getElementById("btn-draft");
  banner.classList.toggle("hidden", !editing);
  if (editing){
    const name = editing.round ? `${editing.round}・${editing.lap}周目` : "（回次未入力）";
    document.getElementById("edit-banner-text").textContent = editing.draft
      ? `一時保存した「${name}」の続きを入力中` : `「${name}（${editing.date || ""}）」を編集中`;
  }
  save.textContent = editing && !editing.draft ? "変更を保存する" : "この回を保存する";
  // 保存済みの記録を編集中は「一時保存」を出さない（下書きに戻すとグラフから消えてしまうため）
  draft.classList.toggle("hidden", !!(editing && !editing.draft));
}
// その日に何を解いたかは「前回の保存（または読み込み）から新しく入力・変更したマス」で判断する
let baseline = {};
function cellSnapshot(){ const o = {}; document.querySelectorAll("#score-body input").forEach(el => o[el.id] = el.value.trim()); return o; }
function changedItems(){
  const items = [];
  for (const [ja,lat] of KU){
    const cell = (id, subj, q) => {
      const el = document.getElementById(id); if (!el) return;
      const v = el.value.trim(); if (v === "" || v === (baseline[id] ?? "")) return;
      const n = parseInt(v, 10); if (isNaN(n)) return;
      items.push({ ku: ja, subj, c: Math.max(0, Math.min(n, q)), q });
    };
    SUBJECTS.forEach((s, i) => { if (s !== PCB) cell(`sc_${lat}_${i}`, s, COUNTS[ja][s]); });
    PCB_SUBS.forEach((sub, k) => cell(`sc_${lat}_pcb${k}`, sub, SUB_COUNTS[ja][sub]));
  }
  return items;
}
function resetForm(){
  document.querySelectorAll("#score-body input").forEach(el => el.value = "");
  setRound("");
  lapTouched = false; autoLap();
  document.getElementById("in-date").value = todayStr();
  document.getElementById("in-kinshi").value = 0;
  document.getElementById("pcb-note").classList.add("hidden");
  qAns = EMPTY_ANS.split("");
  if (inputMode === "q"){ loadQSubj(); renderQGrid(); qApply(); }
  formDirty = false; baseline = {}; clearTimeout(autoTimer); setAutoStatus(""); formGen++;
  updateEditUI(); updateLiveJudge();
}
function fillForm(r){
  setRound(r.round);
  lapInput.value = r.round ? lapOf(r) : ""; lapTouched = !!r.round; updateLapHint();
  document.getElementById("in-date").value = r.date || "";
  document.getElementById("in-target").value = r.target ?? 65;
  document.getElementById("in-kinshi").value = r.kinshi ?? 0;
  const sc = r.scores || {};
  const put = (id, v) => { const el = document.getElementById(id); if (el) el.value = (v === undefined || v === null || v === "") ? "" : v; };
  for (const [ja,lat] of KU){
    SUBJECTS.forEach((s, i) => { if (s !== PCB) put(`sc_${lat}_${i}`, sc[ja]?.[s]); });
    PCB_SUBS.forEach((sub, k) => put(`sc_${lat}_pcb${k}`, sc[ja]?.[sub]));
  }
  // 内訳入力の追加前に保存した記録は、物理・化学・生物の合計しかないので入れ直してもらう
  const note = document.getElementById("pcb-note");
  if (r.scores && !hasDetail(r)){
    const t = KU.map(([ja]) => `${ja} ${sc[ja]?.[PCB] || 0}問`).join("／");
    note.textContent = `この記録には物理・化学・生物の内訳がありません（保存されていた合計：${t}）。内訳を入力し直してから保存してください。`;
    note.classList.remove("hidden");
  } else note.classList.add("hidden");
  // 1問ずつ〇×で入力した記録は、〇×と科目の設定も読み込む
  if (r.inputMode === "q" && typeof r.answers === "string" && r.answers.length === QN){
    qAns = r.answers.split("");
    if (typeof r.qsubj === "string" && r.qsubj.length === QN){ qSubj = r.qsubj.split(""); qSubjFrom = "saved"; qSubjTouched = false; }
    else loadQSubj();
    setInputMode("q");
  } else { qAns = EMPTY_ANS.split(""); qSubj = null; setInputMode("score"); }
}
function startEdit(id){
  const r = [...allRecords, ...allDrafts].find(x => x.id === id);
  if (!r) return;
  if (kindOf(r) !== mode){
    if (formDirty && !confirm("入力中の内容がまだ保存されていません。破棄してこの記録を開きますか？")) return;
    formDirty = false; setMode(kindOf(r));
  }
  if (formDirty && !(editing && editing.id === id)
      && !confirm("入力中の内容がまだ保存されていません。破棄してこの記録を開きますか？")) return;
  editing = { id, draft: !!r.draft, round: r.round, lap: lapOf(r), date: r.date };
  fillForm(r); formDirty = false; baseline = cellSnapshot(); clearTimeout(autoTimer); setAutoStatus(""); formGen++;
  clearSaveMsg(); updateEditUI(); updateLiveJudge();
  showPage("input");
}
// 保存は1つずつ順番に行う（自動の一時保存の途中で「保存」を押しても、記録が2つできないように）
function saveRecord(asDraft, auto = false){
  if (!auto){ clearTimeout(autoTimer); autoTimer = null; }
  const run = saveChain.then(() => doSaveRecord(asDraft, auto));
  saveChain = run.catch(() => {});
  return run;
}
async function doSaveRecord(asDraft, auto){
  // 順番待ちの間に手動で保存された・編集する記録が変わったなどで、自動保存する必要がなくなっていたら何もしない
  if (auto && !canAutoSave()) return;
  const msg = document.getElementById("save-msg");
  if (!auto) clearSaveMsg();
  const round = getRound();
  const date = document.getElementById("in-date").value;
  // 一時保存は回次・日付が未入力でもできる
  if (!asDraft){
    if (!round){ msg.className="msg err"; msg.textContent = MODES[mode].what + (roundSel.value === ROUND_OTHER ? "を入力してください。" : "を選んでください。"); return; }
    if (!date){ msg.className="msg err"; msg.textContent="記録日を入力してください。"; return; }
  }
  const lap = readLap(), kind = mode, gen = formGen, target = editing;
  const payload = { kind, round, lap, date, target: num("in-target",65), kinshi: num("in-kinshi",0), scores: readScores(), savedAt: new Date().toISOString() };
  if (asDraft) payload.draft = true;
  if (inputMode === "q") Object.assign(payload, { inputMode: "q", answers: qAns.join(""), qsubj: qSubj.join("") });
  const items = changedItems(), snap = cellSnapshot(), seq = changeSeq;
  const btns = [document.getElementById("btn-save"), document.getElementById("btn-draft")];
  if (!auto) btns.forEach(b => b.disabled = true);
  saveRunning = true;
  if (auto) setAutoStatus("自動で一時保存しています…");
  try {
    const blob = await encryptJSON(payload);
    const col = collection(db,"users",currentUser.uid,"records");
    const wasEditingFinal = target && !target.draft;
    let recordId;
    if (target){
      recordId = target.id;
      await updateDoc(doc(col, target.id), { payload: blob, updatedAt: serverTimestamp() });
    } else {
      const ref = await addDoc(col, { createdAt: serverTimestamp(), payload: blob });
      recordId = ref.id;
      if (asDraft && gen === formGen) editing = { id: ref.id, draft: true };
    }
    // 保存済みの記録を直しただけのとき（打ち間違いの修正など）は、カレンダーには記録しない
    let logNote = "";
    if (!wasEditingFinal && items.length){
      try { await addAutoLog(recordId, kind, round ? `${round}（${lap}周目）` : "", items); logNote = "（今日の学習としてカレンダーに記録しました）"; }
      catch(e){ logNote = "（カレンダーへの記録には失敗しました: " + e.message + "）"; }
    }
    // 保存している間に、新しい入力や別の記録に切り替わっていたら、画面には触らず一覧だけ更新する
    if (gen !== formGen){ if (asDraft) upsertDraft({ id: recordId, ...payload }); else loadRecords(); return; }
    baseline = snap;
    if (asDraft){
      // 下書きはフォームにそのまま残し、続けて入力・再度の一時保存（上書き）ができるようにする
      Object.assign(editing, { round, lap, date });
      // 保存している間にさらに入力していたら、その分はまだ保存されていないので、もう一度自動保存する
      if (changeSeq === seq) formDirty = false; else scheduleAutoSave();
      if (auto) setAutoStatus(`自動で一時保存しました（${fmtSaved(payload.savedAt).split(" ")[1]}）`);
      else {
        setAutoStatus("");
        msg.className="msg ok"; msg.textContent="一時保存しました。「記録一覧」の「一時保存中」から、いつでも続きを入力できます。" + logNote;
      }
      updateEditUI();
      upsertDraft({ id: recordId, ...payload });
    } else {
      editing = null; resetForm(); setAutoStatus("");
      msg.className="msg ok"; msg.textContent = (wasEditingFinal ? "変更を保存しました。" : "保存しました。") + logNote;
      loadRecords();
    }
  } catch(e){
    if (auto){ setAutoStatus("自動の一時保存に失敗しました。通信状態を確認して、手動で「一時保存」を押してください。", true); }
    else { msg.className="msg err"; msg.textContent=(asDraft ? "一時保存" : "保存") + "に失敗しました: " + e.message; }
  }
  finally { saveRunning = false; if (!auto) btns.forEach(b => b.disabled = false); }
}
// 一時保存した下書きを手元の一覧に反映する（自動保存のたびに全記録を読み直さないように）
function upsertDraft(r){
  allDrafts = [r, ...allDrafts.filter(x => x.id !== r.id)];
  allDrafts.sort((a,b)=>(b.savedAt||"").localeCompare(a.savedAt||""));
  assignLaps();
  drafts = mode ? allDrafts.filter(x => kindOf(x) === mode) : [];
  renderDrafts();
}
async function loadRecords(){
  const snap = await getDocs(collection(db,"users",currentUser.uid,"records"));
  allRecords = []; allDrafts = [];
  for (const dd of snap.docs){ try {
    const p = await decryptJSON(dd.data().payload);
    if (p && p.scores) (p.draft ? allDrafts : allRecords).push({ id: dd.id, ...p });
  } catch(e){} }
  allRecords.sort((a,b)=>(a.date||"").localeCompare(b.date||""));
  assignLaps();
  allDrafts.sort((a,b)=>(b.savedAt||"").localeCompare(a.savedAt||""));
  records = mode ? allRecords.filter(r => kindOf(r) === mode) : [];
  drafts = mode ? allDrafts.filter(r => kindOf(r) === mode) : [];
  renderChart(); renderList(); renderCalendar();
  if (mode && document.activeElement !== lapInput) updateLapHint();
  if (inputMode === "q" && qSubj) renderQGrid(); // 過去に間違えた回数の表示を最新の記録に合わせる
}
function esc(s){ return (s||"").replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function fmtSaved(iso){
  if (!iso) return "";
  const d = new Date(iso); if (isNaN(d)) return "";
  const p = n => String(n).padStart(2,"0");
  return `${d.getMonth()+1}/${d.getDate()} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function renderDrafts(){
  const box = document.getElementById("draft-box"), el = document.getElementById("draft-list");
  box.classList.toggle("hidden", !drafts.length);
  el.innerHTML = drafts.map(r => {
    const j = judge(r.scores, r.target??65, r.kinshi??0);
    return `<div class="rec draft">
      <div class="rec-main"><strong>${esc(r.round) || "（回次未入力）"}</strong>${r.round ? `<span class="lap-chip">${lapText(r)}</span>` : ""}<span class="rec-date">${esc(r.date)}</span></div>
      <div class="rec-score"><span class="badge draft">一時保存</span> ここまで ${j.totalCorrect}問正解 <span class="rec-date">最終保存 ${esc(fmtSaved(r.savedAt))}</span></div>
      <div class="rec-actions"><button class="btn-ghost edit" data-id="${r.id}">続きを入力</button><button class="btn-ghost del" data-id="${r.id}">削除</button></div>
    </div>`;
  }).join("");
  el.querySelectorAll(".edit").forEach(b => b.onclick = () => startEdit(b.dataset.id));
  el.querySelectorAll(".del").forEach(b => b.onclick = () => delRecord(b.dataset.id));
}
function renderList(){
  renderDrafts();
  const el = document.getElementById("record-list");
  if (!records.length){ el.innerHTML = '<p class="note">まだ記録がありません。</p>'; return; }
  el.innerHTML = [...records].reverse().map(r=>{
    const j = judge(r.scores, r.target??65, r.kinshi??0);
    const badge = j.pass ? '<span class="badge pass">合格</span>' : '<span class="badge fail">未達</span>';
    return `<div class="rec">
      <div class="rec-main"><strong>${esc(r.round)}</strong><span class="lap-chip">${lapText(r)}</span><span class="rec-date">${esc(r.date)}</span></div>
      <div class="rec-score">総得点 ${j.totalPct.toFixed(1)}％ ・ 必須 ${j.hisPct.toFixed(1)}％ ${badge}</div>
      <div class="rec-actions"><button class="btn-ghost edit" data-id="${r.id}">編集</button><button class="btn-ghost del" data-id="${r.id}">削除</button></div>
    </div>`;
  }).join("");
  el.querySelectorAll(".edit").forEach(b=> b.onclick = ()=>startEdit(b.dataset.id));
  el.querySelectorAll(".del").forEach(b=> b.onclick = ()=>delRecord(b.dataset.id));
}
async function delRecord(id){
  if (!confirm("この記録を削除しますか？")) return;
  await deleteDoc(doc(db,"users",currentUser.uid,"records",id));
  // 編集中の記録を消した場合は、入力内容は残したまま新規入力扱いに戻す
  if (editing && editing.id === id){ editing = null; updateEditUI(); }
  loadRecords();
}
// ---- 科目別の正答率 ----
let subjChart = null;
const subjSel = document.getElementById("subj-rec"), cmpSel = document.getElementById("subj-cmp");
subjSel.onchange = cmpSel.onchange = renderSubject;
const hasDetail = r => r && r.scores && r.scores.必須 && r.scores.必須.物理 !== undefined;
function subjectRates(r, detail){
  // 内訳がある記録は「物理・化学・生物（計）」と、その下に物理・化学・生物をそれぞれ並べる
  const names = detail ? [PCB, ...PCB_SUBS, ...SUBJECTS.slice(1)] : SUBJECTS;
  return names.map(name => {
    let c = 0, q = 0;
    for (const ku of ["必須","理論","実践"]){
      const isSub = PCB_SUBS.includes(name);
      c += (r.scores?.[ku]?.[name]) || 0;
      q += isSub ? SUB_COUNTS[ku][name] : COUNTS[ku][name];
    }
    const isSub = PCB_SUBS.includes(name);
    const label = isSub ? `└ ${name}` : (name === PCB && detail ? `${PCB}（計）` : name);
    // 得意・苦手のまとめでは、内訳があるときは（計）を除いて二重に数えないようにする
    return { name, label, sub: isSub, inSummary: !(detail && name === PCB), c, q, pct: q ? c / q * 100 : 0 };
  });
}
const recLabel = r => `${r.round || ""} ${lapText(r)}（${r.date || ""}）`;
function fillSubjSelects(){
  const opts = records.map((r, i) => `<option value="${i}">${esc(recLabel(r, i))}</option>`).join("");
  const prevRec = subjSel.value, prevCmp = cmpSel.value;
  subjSel.innerHTML = opts;
  cmpSel.innerHTML = '<option value="">比較しない</option>' + opts;
  subjSel.value = prevRec !== "" && +prevRec < records.length ? prevRec : String(records.length - 1);
  cmpSel.value = prevCmp !== "" && +prevCmp < records.length ? prevCmp : (records.length > 1 ? "0" : "");
}
function renderSubject(){
  const box = document.getElementById("subj-box"), canvas = document.getElementById("subj-chart");
  if (subjChart){ subjChart.destroy(); subjChart = null; }
  if (!records.length){ box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  const r = records[+subjSel.value], cmp = cmpSel.value === "" ? null : records[+cmpSel.value];
  const detail = hasDetail(r) && (!cmp || hasDetail(cmp));
  const rates = subjectRates(r, detail), cmpRates = cmp ? subjectRates(cmp, detail) : null;
  const colorOf = p => p >= 65 ? "#3b82f6" : p >= 50 ? "#f59e0b" : "#ef4444";
  const datasets = [];
  if (cmpRates) datasets.push({ label: recLabel(cmp, +cmpSel.value), data: cmpRates.map(x => +x.pct.toFixed(1)), backgroundColor:"#cbd5e1", borderRadius:6 });
  datasets.push({ label: recLabel(r, +subjSel.value), data: rates.map(x => +x.pct.toFixed(1)), backgroundColor: rates.map(x => colorOf(x.pct)), borderRadius:6 });
  canvas.parentElement.style.height = (60 + rates.length * (cmpRates ? 34 : 26)) + "px";
  subjChart = new Chart(canvas, {
    type:"bar",
    data:{ labels: rates.map(x => x.label), datasets },
    options:{ indexAxis:"y", maintainAspectRatio:false,
      scales:{ x:{ min:0, max:100, title:{ display:true, text:"正答率 %" }, grid:{ color:"#e0ecfb" } },
               y:{ grid:{ display:false }, ticks:{ color: ctx => rates[ctx.index]?.sub ? "#5b7394" : "#1e3a5f",
                   font: ctx => ({ weight: rates[ctx.index]?.sub ? "normal" : "bold" }) } } },
      plugins:{ legend:{ display: !!cmpRates, position:"bottom" },
        tooltip:{ callbacks:{ label: ctx => {
          const src = ctx.datasetIndex === datasets.length - 1 ? rates : cmpRates;
          const x = src[ctx.dataIndex]; return ` ${x.c} / ${x.q}問（${x.pct.toFixed(1)}％）`;
        } } } } }
  });
  // 得意・苦手のまとめ
  const sorted = rates.filter(x => x.inSummary).sort((a, b) => b.pct - a.pct);
  const list = xs => xs.map(x => `${x.name} ${x.pct.toFixed(0)}％`).join("、");
  let html = `<p><span class="ok">得意</span>：${list(sorted.slice(0, 2))}</p><p><span class="ng">苦手</span>：${list(sorted.slice(-2).reverse())}</p>`;
  if (cmpRates){
    const diff = rates.map((x, i) => ({ name: x.name, inSummary: x.inSummary, d: x.pct - cmpRates[i].pct }))
      .filter(x => x.inSummary).sort((a, b) => b.d - a.d);
    const up = diff.filter(x => x.d > 0).slice(0, 3), down = diff.filter(x => x.d < 0).reverse().slice(0, 3);
    if (up.length) html += `<p>伸びた科目：${up.map(x => `${x.name}（+${x.d.toFixed(0)}pt）`).join("、")}</p>`;
    if (down.length) html += `<p>下がった科目：${down.map(x => `${x.name}（${x.d.toFixed(0)}pt）`).join("、")}</p>`;
  }
  if (!detail) html += '<p class="note">※物理・化学・生物の内訳がない記録（内訳入力の追加前に保存した記録）を含むため、まとめて表示しています。</p>';
  document.getElementById("subj-summary").innerHTML = html;
}
function renderChart(){
  fillSubjSelects(); renderSubject();
  const empty = document.getElementById("chart-empty"), canvas = document.getElementById("chart");
  if (!records.length){ empty.style.display="block"; canvas.style.display="none"; if (chartInstance){ chartInstance.destroy(); chartInstance=null; } return; }
  empty.style.display="none"; canvas.style.display="block";
  const labels = records.map(r=>r.date);
  const totalData = records.map(r=>+judge(r.scores, r.target??65, r.kinshi??0).totalPct.toFixed(1));
  const hisData = records.map(r=>+judge(r.scores, r.target??65, r.kinshi??0).hisPct.toFixed(1));
  if (chartInstance) chartInstance.destroy();
  chartInstance = new Chart(canvas, {
    type:"line",
    data:{ labels, datasets:[
      { label:"総得点率(%)", data:totalData, borderColor:"#3b82f6", backgroundColor:"rgba(59,130,246,0.12)", fill:true, pointRadius:4, tension:0.3 },
      { label:"必須得点率(%)", data:hisData, borderColor:"#14b8a6", backgroundColor:"#14b8a6", pointRadius:4, tension:0.3 }
    ]},
    options:{ scales:{ y:{ min:0, max:100, title:{ display:true, text:"得点率 %" }, grid:{ color:"#e0ecfb" } }, x:{ grid:{ display:false } } },
      plugins:{ legend:{ position:"bottom" }, tooltip:{ callbacks:{ title: items => { const r = records[items[0].dataIndex]; return `${r.date}  ${roundWithLap(r)}`; } } } } }
  });
}
// ---- 学習カレンダー ----
// users/{uid}/logs/{YYYY-MM} に、その月の学習記録をまとめて暗号化して保存する
// entry: { id, date, kind, round, recordId, auto, items:[{ku, subj, c, q}], memo, updatedAt }
let logMonths = {}, calYM = todayStr().slice(0,7), calSel = todayStr(), logEdit = null;
const logRef = ym => doc(db,"users",currentUser.uid,"logs",ym);
async function loadLogs(){
  const snap = await getDocs(collection(db,"users",currentUser.uid,"logs"));
  const m = {};
  for (const dd of snap.docs){ try { m[dd.id] = (await decryptJSON(dd.data().payload)).entries || []; } catch(e){} }
  logMonths = m; renderCalendar();
}
// 複数の月のデータを読み、fn で書き換えてまとめて保存する（別の端末と同時に書いても消えないようトランザクションで）
async function mutateMonths(yms, fn){
  yms = [...new Set(yms)];
  const result = await runTransaction(db, async tx => {
    const m = {};
    for (const ym of yms){
      const snap = await tx.get(logRef(ym));
      m[ym] = snap.exists() ? ((await decryptJSON(snap.data().payload)).entries || []) : [];
    }
    fn(m);
    for (const ym of yms){
      if (m[ym].length) tx.set(logRef(ym), { payload: await encryptJSON({ entries: m[ym] }), updatedAt: serverTimestamp() });
      else tx.delete(logRef(ym));
    }
    return m;
  });
  Object.assign(logMonths, result);
  renderCalendar();
}
async function addAutoLog(recordId, kind, round, items){
  const date = todayStr(), ym = date.slice(0,7);
  await mutateMonths([ym], m => {
    let e = m[ym].find(x => x.date === date && x.recordId === recordId && x.auto);
    if (!e){ e = { id: crypto.randomUUID(), date, kind, round: "", recordId, auto: true, items: [], memo: "" }; m[ym].push(e); }
    if (!e.titleEdited) e.round = round || e.round || "";
    for (const it of items){
      const i = e.items.findIndex(x => x.ku === it.ku && x.subj === it.subj);
      if (i >= 0) e.items[i] = it; else e.items.push(it);
    }
    e.updatedAt = new Date().toISOString();
  });
}
const entriesOn = date => (logMonths[date.slice(0,7)] || []).filter(e => e.date === date);
const recordsOn = date => allRecords.filter(r => r.date === date);
const KIND_SHORT = { kako:"過去問", moshi:"模擬試験" };
const WEEK = ["日","月","火","水","木","金","土"];
function itemsText(items){
  return ["必須","理論","実践"].map(ku => {
    const xs = (items || []).filter(x => x.ku === ku);
    return xs.length ? `<li>${ku}：${xs.map(x => `${esc(x.subj)} ${x.c}/${x.q}`).join("、")}</li>` : "";
  }).join("");
}
function renderCalendar(){
  const grid = document.getElementById("cal-grid");
  if (!grid || document.getElementById("page-calendar").classList.contains("hidden")) return;
  const [y, m] = calYM.split("-").map(Number);
  document.getElementById("cal-title").textContent = `${y}年${m}月`;
  const first = new Date(y, m - 1, 1).getDay(), days = new Date(y, m, 0).getDate(), today = todayStr();
  let html = '<span class="cal-cell empty"></span>'.repeat(first);
  for (let d = 1; d <= days; d++){
    const date = ymd(new Date(y, m - 1, d));
    const nLog = entriesOn(date).length, nRec = recordsOn(date).length;
    const dots = '<span class="cal-dot"></span>'.repeat(Math.min(nLog, 4)) + '<span class="cal-dot cal-dot-rec"></span>'.repeat(Math.min(nRec, 3));
    const cls = ["cal-cell", date === today ? "today" : "", date === calSel ? "selected" : "", nLog ? "has" : ""].join(" ");
    html += `<button class="${cls}" data-date="${date}"><span>${d}</span><span class="cal-dots">${dots}</span></button>`;
  }
  grid.innerHTML = html;
  grid.querySelectorAll("button.cal-cell").forEach(b => b.onclick = () => { calSel = b.dataset.date; logEdit = null; renderCalendar(); });
  renderDay();
}
function renderDay(){
  const box = document.getElementById("cal-day"), date = calSel;
  const d = new Date(date + "T00:00:00");
  const logs = entriesOn(date), recs = recordsOn(date);
  let html = `<h3>${d.getMonth()+1}月${d.getDate()}日（${WEEK[d.getDay()]}）の学習</h3>`;
  for (const e of logs){
    if (logEdit && logEdit.id === e.id){ html += editFormHTML(); continue; }
    const kind = KIND_SHORT[e.kind] || "メモ";
    html += `<div class="log">
      <div><span class="log-kind">${kind}</span><span class="log-title">${esc(e.round) || (e.kind ? "（回次未入力）" : "")}</span></div>
      ${e.items && e.items.length ? `<ul class="log-items">${itemsText(e.items)}</ul>` : ""}
      ${e.memo ? `<p class="log-memo">${esc(e.memo)}</p>` : ""}
      <div class="log-actions"><button class="btn-ghost edit" data-act="edit" data-id="${e.id}">編集</button><button class="btn-ghost del" data-act="del" data-id="${e.id}">削除</button></div>
    </div>`;
  }
  if (logEdit && logEdit.isNew) html += editFormHTML();
  for (const r of recs){
    const j = judge(r.scores, r.target??65, r.kinshi??0);
    html += `<div class="log saved">
      <div><span class="log-kind">${KIND_SHORT[kindOf(r)]}</span><span class="log-title">${esc(roundWithLap(r))}</span>（記録日がこの日の採点記録）</div>
      <p class="log-memo">総得点 ${j.totalPct.toFixed(1)}％ ・ 必須 ${j.hisPct.toFixed(1)}％</p>
      <div class="log-actions"><button class="btn-ghost edit" data-act="open" data-id="${r.id}">記録を開く</button></div>
    </div>`;
  }
  if (!logs.length && !recs.length && !(logEdit && logEdit.isNew)) html += '<p class="note">この日の記録はまだありません。</p>';
  if (!logEdit) html += '<button class="btn-ghost" data-act="new">＋ この日にメモを追加</button>';
  html += '<div id="log-msg"></div>';
  box.innerHTML = html;
  box.querySelectorAll("[data-act]").forEach(b => b.onclick = () => dayAction(b.dataset.act, b.dataset.id, b.dataset.i));
}
function editFormHTML(){
  const e = logEdit;
  const items = e.items.map((x, i) => `<div class="item-row"><span>${x.ku}：${esc(x.subj)} ${x.c}/${x.q}</span><button class="btn-ghost del" data-act="rmitem" data-i="${i}">削除</button></div>`).join("");
  return `<div class="log log-edit">
    <label>日付</label><input type="date" id="le-date" value="${esc(e.date)}">
    <label>タイトル（回次など）</label><input type="text" id="le-round" value="${esc(e.round)}" placeholder="例：第110回">
    ${e.items.length ? `<label>解いた科目</label>${items}` : ""}
    <label>メモ</label><textarea id="le-memo" placeholder="例：薬理の復習。間違えた問題を解き直す">${esc(e.memo)}</textarea>
    <div class="log-actions"><button class="btn-ghost" data-act="cancel">キャンセル</button><button class="btn-ghost edit" data-act="save">保存</button></div>
  </div>`;
}
function readEditForm(){
  if (!logEdit || !document.getElementById("le-date")) return;
  logEdit.date = document.getElementById("le-date").value;
  logEdit.round = document.getElementById("le-round").value.trim();
  logEdit.memo = document.getElementById("le-memo").value.trim();
}
async function dayAction(act, id, i){
  const msg = () => document.getElementById("log-msg");
  const fail = (t, e) => { const m = msg(); if (m){ m.className = "msg err"; m.textContent = t + (e ? ": " + e.message : ""); } };
  if (act === "open"){ startEdit(id); return; }
  if (act === "new"){ logEdit = { id: crypto.randomUUID(), isNew: true, date: calSel, kind: null, round: "", items: [], memo: "" }; renderDay(); document.getElementById("le-memo").focus(); return; }
  if (act === "edit"){ const e = entriesOn(calSel).find(x => x.id === id); if (!e) return; logEdit = { ...e, items: [...(e.items || [])], memo: e.memo || "", round: e.round || "", origDate: e.date }; renderDay(); return; }
  if (act === "cancel"){ logEdit = null; renderDay(); return; }
  if (act === "rmitem"){ readEditForm(); logEdit.items.splice(+i, 1); renderDay(); return; }
  if (act === "del"){
    if (!confirm("このカレンダーの記録を削除しますか？\n（採点の記録そのものは消えません）")) return;
    const ym = calSel.slice(0,7);
    try { await mutateMonths([ym], m => { m[ym] = m[ym].filter(x => x.id !== id); }); } catch(e){ fail("削除に失敗しました", e); }
    return;
  }
  if (act === "save"){
    readEditForm();
    const e = logEdit;
    if (!e.date){ fail("日付を入力してください。"); return; }
    if (!e.items.length && !e.memo && !e.round){ fail("タイトルかメモを入力してください。"); return; }
    const oldYm = (e.origDate || e.date).slice(0,7), newYm = e.date.slice(0,7);
    const prev = e.isNew ? null : entriesOn(e.origDate).find(x => x.id === e.id);
    const entry = { id: e.id, date: e.date, kind: e.kind || null, round: e.round, recordId: e.recordId || null, auto: !!e.auto,
      items: e.items, memo: e.memo, updatedAt: new Date().toISOString(), titleEdited: !!(prev && (prev.titleEdited || prev.round !== e.round)) };
    try {
      await mutateMonths([oldYm, newYm], m => {
        m[oldYm] = m[oldYm].filter(x => x.id !== e.id);
        m[newYm].push(entry);
      });
      logEdit = null;
      if (e.date !== calSel){ calSel = e.date; calYM = newYm; }
      renderCalendar();
    } catch(err){ fail("保存に失敗しました", err); }
  }
}
// 月を移動したら、その月の今日（なければ1日）を選ぶ
function moveMonth(delta){
  const [y,m] = calYM.split("-").map(Number);
  calYM = ymd(new Date(y, m - 1 + delta, 1)).slice(0,7);
  calSel = todayStr().startsWith(calYM) ? todayStr() : calYM + "-01";
  logEdit = null; renderCalendar();
}
document.getElementById("cal-prev").onclick = () => moveMonth(-1);
document.getElementById("cal-next").onclick = () => moveMonth(1);
document.getElementById("cal-today").onclick = () => { calSel = todayStr(); calYM = calSel.slice(0,7); logEdit = null; renderCalendar(); };

// ---- カレンダー機能の追加前に一時保存していた分を、1回だけカレンダーに反映する ----
// 一時保存の記録には「最後に保存した日時」しかないので、その日付にまとめて入れる（あとから日付は編集できる）
// 未入力と 0 は保存時に区別できないため、1問以上正解している科目だけを対象にする
async function backfillDrafts(){
  const uid = currentUser.uid, userRef = doc(db,"users",uid);
  if ((await getDoc(userRef)).data()?.logsBackfilled) return;
  const add = {};
  for (const r of allDrafts){
    const covered = new Set();
    for (const list of Object.values(logMonths)) for (const e of list)
      if (e.recordId === r.id) for (const it of e.items || []) covered.add(it.ku + "|" + it.subj);
    const items = [];
    for (const [ja] of KU){
      const names = SUBJECTS.flatMap(s => s === PCB ? (hasDetail(r) ? PCB_SUBS : [PCB]) : [s]);
      for (const name of names){
        const q = PCB_SUBS.includes(name) ? SUB_COUNTS[ja][name] : COUNTS[ja][name];
        const c = r.scores?.[ja]?.[name] || 0;
        if (q && c > 0 && !covered.has(ja + "|" + name)) items.push({ ku: ja, subj: name, c, q });
      }
    }
    if (!items.length) continue;
    const saved = r.savedAt ? new Date(r.savedAt) : null;
    const date = saved && !isNaN(saved) ? ymd(saved) : todayStr(), ym = date.slice(0,7);
    (add[ym] ||= []).push({ id: crypto.randomUUID(), date, kind: kindOf(r), round: r.round || "", recordId: r.id, auto: true, items,
      memo: "カレンダー機能の追加前に一時保存していた分です（日付は最後に一時保存した日）。", updatedAt: new Date().toISOString() });
  }
  if (Object.keys(add).length) await mutateMonths(Object.keys(add), m => { for (const ym in add) m[ym].push(...add[ym]); });
  await setDoc(userRef, { logsBackfilled: true }, { merge: true });
}
