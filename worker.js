const API_KEY = "AIzaSyASXikuphyoknTFm-uclpf4-_qFTXoI78M";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json; charset=utf-8"
};
const reply = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: cors });

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function enc(obj) { return b64url(new TextEncoder().encode(JSON.stringify(obj))); }
function pemBytes(pem) {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const raw = atob(body); const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
async function googleAccessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const head = enc({ alg: "RS256", typ: "JWT" });
  const claim = enc({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/datastore", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 });
  const unsigned = `${head}.${claim}`;
  const key = await crypto.subtle.importKey("pkcs8", pemBytes(sa.private_key), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const assertion = `${unsigned}.${b64url(new Uint8Array(sig))}`;
  const res = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }) });
  const data = await res.json();
  if (!res.ok || !data.access_token) throw new Error("Не удалось авторизовать сервер Firebase.");
  return data.access_token;
}
async function getDoc(project, path, token) {
  const url = `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents/${path}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  const data = await res.json();
  if (!res.ok) throw new Error("Не удалось прочитать данные Firestore.");
  return data;
}
function strField(doc, key) { return doc?.fields?.[key]?.stringValue || ""; }
function balanceField(doc) {
  const v = doc?.fields?.state?.mapValue?.fields?.balance;
  return Number(v?.integerValue ?? v?.doubleValue ?? 0);
}
async function verifyFirebaseUser(idToken) {
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken })
  });
  const data = await res.json();
  const user = data.users?.[0];
  if (!res.ok || !user?.localId || user.emailVerified !== true) throw new Error("Войди в подтверждённый аккаунт CaseUp заново.");
  return user.localId;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "POST") return reply({ error: "Используй POST." }, 405);
    try {
      const auth = request.headers.get("Authorization") || "";
      const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
      const body = await request.json();
      const amount = body.amount;
      const username = String(body.username || "").trim().replace(/^@/, "");
      if (!Number.isSafeInteger(amount) || amount <= 0) return reply({ error: "Укажи целое количество апов больше нуля." }, 400);
      if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return reply({ error: "Некорректный юзернейм." }, 400);

      const senderUid = await verifyFirebaseUser(idToken);
      const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
      const project = sa.project_id;
      if (!project || project !== "caseup-f8d95") throw new Error("Ключ Firebase относится не к проекту CaseUp.");
      const accessToken = await googleAccessToken(sa);
      const name = await getDoc(project, `usernames/${encodeURIComponent(username.toLowerCase())}`, accessToken);
      const recipientUid = strField(name, "uid");
      if (!recipientUid) return reply({ error: "Игрок с таким юзернеймом не найден." }, 404);
      if (recipientUid === senderUid) return reply({ error: "Нельзя передать апы самому себе." }, 400);

      const [sender, recipient] = await Promise.all([
        getDoc(project, `users/${senderUid}`, accessToken),
        getDoc(project, `users/${recipientUid}`, accessToken)
      ]);
      if (!sender || !recipient || !sender.updateTime || !recipient.updateTime) return reply({ error: "Не удалось найти оба профиля." }, 404);
      const senderName = strField(sender, "username");
      if (!senderName) return reply({ error: "У отправителя не найден игровой логин." }, 409);
      const senderBalance = balanceField(sender), recipientBalance = balanceField(recipient);
      if (!Number.isSafeInteger(senderBalance) || !Number.isSafeInteger(recipientBalance) || senderBalance < 0 || recipientBalance < 0 || senderBalance < amount) return reply({ error: "На балансе недостаточно апов или данные баланса некорректны." }, 409);
      if (!Number.isSafeInteger(recipientBalance + amount)) return reply({ error: "У получателя слишком большой баланс для этого перевода." }, 409);

      const base = `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents`;
      // Firestore commit Write.update.name must be a resource name, not an HTTPS URL.
      const resourceRoot = `projects/${project}/databases/(default)/documents`;
      const writes = [
        { update: { name: `${resourceRoot}/users/${senderUid}`, fields: { state: { mapValue: { fields: { balance: { integerValue: String(senderBalance - amount) } } } } } }, updateMask: { fieldPaths: ["state.balance"] }, currentDocument: { updateTime: sender.updateTime } },
        { update: { name: `${resourceRoot}/users/${recipientUid}`, fields: { state: { mapValue: { fields: { balance: { integerValue: String(recipientBalance + amount) } } } } } }, updateMask: { fieldPaths: ["state.balance"] }, currentDocument: { updateTime: recipient.updateTime } }
      ];
      const commit = await fetch(`${base}:commit`, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify({ writes }) });
      const result = await commit.json().catch(() => ({}));
      if (!commit.ok) {
        // Return a useful, bounded diagnostic without exposing tokens or service-account data.
        const code = String(result?.error?.status || `HTTP_${commit.status}`).slice(0, 60);
        const detail = String(result?.error?.message || "Firestore не принял запись.").slice(0, 240);
        const isConflict = commit.status === 409 || code === "ABORTED" || code === "FAILED_PRECONDITION";
        return reply({ error: isConflict
          ? `Конфликт записи (${code}): ${detail}. Обнови страницу и попробуй ещё раз.`
          : `Ошибка Firestore (${code}): ${detail}` }, isConflict ? 409 : 500);
      }
      return reply({ ok: true, amount, balance: senderBalance - amount });
    } catch (e) {
      return reply({ error: e?.message || "Внутренняя ошибка перевода." }, 500);
    }
  }
};
