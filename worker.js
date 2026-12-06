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
function firestoreBase(project) { return `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents`; }
function firestoreDocumentName(project, path) { return `projects/${project}/databases/(default)/documents/${path}`; }
async function getDoc(project, path, token) {
  const res = await fetch(`${firestoreBase(project)}/${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  const data = await res.json();
  if (!res.ok) throw new Error("Не удалось прочитать данные Firestore.");
  return data;
}
async function patchDoc(project, path, fields, token) {
  const url = new URL(`${firestoreBase(project)}/${path}`);
  for (const key of Object.keys(fields)) url.searchParams.append("updateMask.fieldPaths", key);
  const res = await fetch(url, { method: "PATCH", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ fields }) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error("Не удалось сохранить данные Telegram в Firestore.");
  return data;
}
async function deleteDoc(project, path, token) {
  const res = await fetch(`${firestoreBase(project)}/${path}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok && res.status !== 404) throw new Error("Не удалось закрыть одноразовую ссылку Telegram.");
}
function strField(doc, key) { return doc?.fields?.[key]?.stringValue || ""; }
function numValue(value) { return Number(value?.integerValue ?? value?.doubleValue ?? value?.timestampValue ?? 0); }
function balanceField(doc) { return numValue(doc?.fields?.state?.mapValue?.fields?.balance); }
function activeSubscriptionFromDoc(doc) {
  const tier = String(doc?.fields?.tier?.stringValue || "").toLowerCase();
  const expiresAt = numValue(doc?.fields?.expiresAt);
  if (!["vip", "prime", "suprime"].includes(tier) || expiresAt <= Date.now()) return null;
  return { tier, expiresAt, startedAt: numValue(doc?.fields?.startedAt) };
}
function rankTier(tier) { return ({ vip: 1, prime: 2, suprime: 3 })[tier] || 0; }
function firestoreNumber(value) { return { doubleValue: String(value) }; }
function firestoreString(value) { return { stringValue: String(value) }; }
async function firestoreCommit(project, writes, token) {
  const base = firestoreBase(project);
  const res = await fetch(`${base}:commit`, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ writes }) });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}
async function verifyFirebaseUser(idToken) {
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken })
  });
  const data = await res.json();
  const user = data.users?.[0];
  if (!res.ok || !user?.localId || (user.emailVerified !== true && !user.phoneNumber)) throw new Error("Войди в подтверждённый аккаунт CaseUp заново.");
  return user.localId;
}
async function firebaseContext(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT) throw new Error("В Cloudflare не найден секрет FIREBASE_SERVICE_ACCOUNT.");
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  if (!sa.project_id || sa.project_id !== "caseup-f8d95") throw new Error("Ключ Firebase относится не к проекту CaseUp.");
  return { sa, project: sa.project_id, accessToken: await googleAccessToken(sa) };
}
async function telegramApi(env, method, payload) {
  if (!env.TELEGRAM_BOT_TOKEN) throw new Error("В Cloudflare не найден секрет TELEGRAM_BOT_TOKEN.");
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.ok !== true) throw new Error(data.description || `Telegram API: ${method} не выполнен.`);
  return data.result;
}
async function webhookSecret(env) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.TELEGRAM_BOT_TOKEN || ""));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
async function ensureTelegramWebhook(env, origin) {
  const secret = await webhookSecret(env);
  await telegramApi(env, "setWebhook", {
    url: `${origin}/telegram/webhook`,
    secret_token: secret,
    allowed_updates: ["message", "pre_checkout_query"],
    drop_pending_updates: false
  });
}
async function sendTelegramMessage(env, chatId, text) {
  return telegramApi(env, "sendMessage", { chat_id: chatId, text, disable_web_page_preview: true });
}
function randomCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return b64url(bytes);
}
async function createTelegramLink(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const uid = await verifyFirebaseUser(idToken);
  const { project, accessToken } = await firebaseContext(env);
  const profile = await getDoc(project, `users/${uid}`, accessToken);
  if (!profile || !strField(profile, "username")) return reply({ error: "Профиль CaseUp не найден." }, 404);
  if (strField(profile, "telegramUserId")) return reply({ ok: true, alreadyLinked: true });
  await ensureTelegramWebhook(env, new URL(request.url).origin);
  const code = randomCode();
  const expiresAt = Math.floor(Date.now() / 1000) + 600;
  await patchDoc(project, `telegramLinkCodes/${code}`, {
    uid: { stringValue: uid },
    expiresAt: { integerValue: String(expiresAt) }
  }, accessToken);
  return reply({ ok: true, url: `https://t.me/caseupbonusbot?start=${code}`, expiresIn: 600 });
}
async function handleTelegramWebhook(request, env) {
  const expected = await webhookSecret(env);
  const supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  if (!supplied || supplied !== expected) return new Response("Unauthorized", { status: 401 });
  const update = await request.json().catch(() => ({}));
  if (update.pre_checkout_query) {
    await handlePreCheckoutQuery(update.pre_checkout_query, env);
    return new Response("ok");
  }
  const message = update.message;
  if (message?.successful_payment) {
    await settleSuccessfulPayment(message, env);
    return new Response("ok");
  }
  if (!message?.chat?.id || message.chat.type !== "private") return new Response("ok");
  const chatId = message.chat.id;
  const telegramUserId = message.from?.id;
  const text = String(message.text || "");
  const match = text.match(/^\/start(?:\s+([A-Za-z0-9_-]{20,80}))?/);
  if (!match || !match[1]) {
    await sendTelegramMessage(env, chatId, "Привет! Чтобы связать Telegram с CaseUp, открой кнопку подключения в разделе бонусов игры.");
    return new Response("ok");
  }
  if (!telegramUserId) return new Response("ok");
  const { project, accessToken } = await firebaseContext(env);
  const code = match[1];
  const codeDoc = await getDoc(project, `telegramLinkCodes/${code}`, accessToken);
  const uid = strField(codeDoc, "uid");
  const expiresAt = numValue(codeDoc?.fields?.expiresAt);
  if (!uid || expiresAt < Math.floor(Date.now() / 1000)) {
    await sendTelegramMessage(env, chatId, "Ссылка устарела или уже использована. Вернись в CaseUp и нажми подключение Telegram ещё раз.");
    if (uid) await deleteDoc(project, `telegramLinkCodes/${code}`, accessToken);
    return new Response("ok");
  }
  const mappingPath = `telegramUsers/${telegramUserId}`;
  const existingMapping = await getDoc(project, mappingPath, accessToken);
  const existingUid = strField(existingMapping, "uid");
  if (existingUid && existingUid !== uid) {
    await sendTelegramMessage(env, chatId, "Этот Telegram уже привязан к другому профилю CaseUp. Один Telegram можно привязать только к одному игровому аккаунту.");
    return new Response("ok");
  }
  await patchDoc(project, mappingPath, { uid: { stringValue: uid } }, accessToken);
  await patchDoc(project, `users/${uid}`, {
    telegramUserId: { stringValue: String(telegramUserId) },
    telegramChatId: { stringValue: String(chatId) },
    telegramLinkedAt: { timestampValue: new Date().toISOString() }
  }, accessToken);
  await deleteDoc(project, `telegramLinkCodes/${code}`, accessToken);
  await sendTelegramMessage(env, chatId, "✅ Telegram успешно привязан к твоему профилю CaseUp! Вернись в игру, подпишись на канал @Caseupup и нажми «Забрать бонус».");
  return new Response("ok");
}
async function createSubscriptionInvoice(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const uid = await verifyFirebaseUser(idToken);
  const body = await request.json().catch(() => ({}));
  const tier = String(body.tier || "").toLowerCase();
  const prices = { vip: 299, prime: 649, suprime: 999 };
  if (!prices[tier]) return reply({ error: "Неизвестный тариф." }, 400);
  const { project, accessToken } = await firebaseContext(env);
  const profile = await getDoc(project, `users/${uid}`, accessToken);
  if (!profile || !profile.updateTime) return reply({ error: "Профиль CaseUp не найден." }, 404);
  const subscriptionDoc = await getDoc(project, `subscriptions/${uid}`, accessToken);
  const active = activeSubscriptionFromDoc(subscriptionDoc);
  if (active && rankTier(active.tier) > rankTier(tier)) return reply({ error: "У тебя уже активен более высокий тариф." }, 409);
  const stars = active && rankTier(active.tier) < rankTier(tier) ? prices[tier] - prices[active.tier] : prices[tier];
  if (!Number.isInteger(stars) || stars <= 0) return reply({ error: "Некорректная стоимость подписки." }, 409);
  const payload = randomCode();
  const now = Date.now();
  await patchDoc(project, `subscriptionInvoices/${payload}`, {
    uid: firestoreString(uid), tier: firestoreString(tier), stars: { integerValue: String(stars) },
    status: firestoreString("pending"), createdAt: firestoreNumber(now), expiresAt: firestoreNumber(now + 2 * 60 * 60 * 1000)
  }, accessToken);
  try {
    await ensureTelegramWebhook(env, new URL(request.url).origin);
    const url = await telegramApi(env, "createInvoiceLink", {
      title: `CaseUp ${tier.toUpperCase()}`,
      description: `Подписка ${tier.toUpperCase()} на 30 дней`,
      payload,
      provider_token: "",
      currency: "XTR",
      prices: [{ label: `${tier.toUpperCase()} · 30 дней`, amount: stars }]
    });
    return reply({ ok: true, url, stars, tier });
  } catch (error) {
    await deleteDoc(project, `subscriptionInvoices/${payload}`, accessToken).catch(() => {});
    throw error;
  }
}
async function ownerGrantSuprime(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);

  const ownerUid = await verifyFirebaseUser(idToken);
  if (ownerUid !== "pfn6jICaIkZxBxwUDzlplkiuHYn1") {
    return reply({ error: "Нет доступа." }, 403);
  }

  const body = await request.json().catch(() => ({}));
  const username = String(body.username || "").trim().replace(/^@/, "");
  if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) {
    return reply({ error: "Некорректный юзернейм. Используй 3–16 символов: латинские буквы, цифры и _." }, 400);
  }

  const { project, accessToken } = await firebaseContext(env);
  const usernameDoc = await getDoc(project, `usernames/${encodeURIComponent(username.toLowerCase())}`, accessToken);
  const targetUid = strField(usernameDoc, "uid");
  if (!targetUid) return reply({ error: `Игрок @${username} не найден. Проверь написание ника.` }, 404);

  const targetProfile = await getDoc(project, `users/${targetUid}`, accessToken);
  if (!targetProfile) return reply({ error: "Профиль игрока не найден." }, 404);
  const targetUsername = strField(targetProfile, "username");
  if (!targetUsername || targetUsername.toLowerCase() !== username.toLowerCase()) {
    return reply({ error: "Индекс ника игрока не совпадает с профилем. Обнови ник/индекс и попробуй снова." }, 409);
  }

  const path = `subscriptions/${targetUid}`;
  const previous = await getDoc(project, path, accessToken);
  const active = activeSubscriptionFromDoc(previous);
  const now = Date.now();
  const duration = 30 * 24 * 60 * 60 * 1000;
  const startedAt = active?.tier === "suprime" ? (active.startedAt || now) : now;
  const expiresAt = (active?.tier === "suprime" ? active.expiresAt : now) + duration;
  const fields = {
    tier: firestoreString("suprime"),
    startedAt: firestoreNumber(startedAt),
    expiresAt: firestoreNumber(expiresAt),
    source: firestoreString("owner-grant")
  };

  // Commit with a precondition so concurrent grants cannot silently overwrite one another.
  const base = firestoreBase(project);
  const write = {
    update: { name: firestoreDocumentName(project, path), fields },
    updateMask: { fieldPaths: Object.keys(fields) },
    currentDocument: previous?.updateTime
      ? { updateTime: previous.updateTime }
      : { exists: false }
  };
  const committed = await firestoreCommit(project, [write], accessToken);
  if (!committed.ok) {
    const detail = String(committed.data?.error?.message || "Firestore не принял запись.").slice(0, 220);
    console.error("Owner Suprime grant commit failed:", committed.status, detail);
    return reply({ error: `Не удалось сохранить Suprime игроку @${targetUsername}: ${detail}` }, committed.status === 409 ? 409 : 500);
  }

  // Verify the actual stored document before reporting success to the owner.
  const saved = await getDoc(project, path, accessToken);
  const verified = activeSubscriptionFromDoc(saved);
  if (!verified || verified.tier !== "suprime" || verified.expiresAt < expiresAt) {
    console.error("Owner Suprime grant verification failed:", targetUid, saved?.fields);
    return reply({ error: `Firestore не подтвердил выдачу Suprime игроку @${targetUsername}. Обнови страницу и проверь подписку.` }, 500);
  }

  return reply({
    ok: true,
    username: targetUsername,
    subscription: {
      tier: "suprime",
      startedAt: verified.startedAt,
      expiresAt: verified.expiresAt,
      source: strField(saved, "source")
    }
  });
}
async function ownerGrantAps(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const uid = await verifyFirebaseUser(idToken);
  if (uid !== "pfn6jICaIkZxBxwUDzlplkiuHYn1") return reply({ error: "Нет доступа." }, 403);

  const body = await request.json().catch(() => ({}));
  const amount = body.amount;
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return reply({ error: "Укажи целое количество апов больше нуля." }, 400);
  }

  const { project, accessToken } = await firebaseContext(env);
  const profile = await getDoc(project, `users/${uid}`, accessToken);
  if (!profile?.updateTime) return reply({ error: "Профиль владельца не найден." }, 404);

  const oldBalance = balanceField(profile);
  if (!Number.isSafeInteger(oldBalance) || oldBalance < 0 ||
      !Number.isSafeInteger(oldBalance + amount)) {
    return reply({ error: "Слишком большое число для баланса." }, 409);
  }

  const newBalance = oldBalance + amount;
  const base = firestoreBase(project);
  const write = {
    update: {
      name: firestoreDocumentName(project, `users/${uid}`),
      fields: { state: { mapValue: { fields: {
        balance: { integerValue: String(newBalance) }
      } } } }
    },
    updateMask: { fieldPaths: ["state.balance"] },
    currentDocument: { updateTime: profile.updateTime }
  };
  const committed = await firestoreCommit(project, [write], accessToken);
  if (!committed.ok) {
    console.error("Owner balance grant Firestore commit failed:", committed.status, committed.data?.error?.message || committed.data);
    return reply({ error: "Баланс изменился одновременно. Обнови страницу и попробуй ещё раз." }, 409);
  }
  return reply({ ok: true, balance: newBalance, amount });
}

async function subscriptionStatus(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const uid = await verifyFirebaseUser(idToken);
  const { project, accessToken } = await firebaseContext(env);
  const doc = await getDoc(project, `subscriptions/${uid}`, accessToken);
  const active = activeSubscriptionFromDoc(doc);
  if (!active) return reply({ ok: true, subscription: null });
  return reply({ ok: true, subscription: { ...active, source: strField(doc, "source") } });
}
async function handlePreCheckoutQuery(query, env) {
  const payload = String(query.invoice_payload || "");
  let ok = false, errorMessage = "Счёт устарел. Создай новый.";
  try {
    const { project, accessToken } = await firebaseContext(env);
    const invoice = await getDoc(project, `subscriptionInvoices/${payload}`, accessToken);
    const fields = invoice?.fields || {};
    const pending = strField(invoice, "status") === "pending";
    const notExpired = numValue(fields.expiresAt) > Date.now();
    const currencyOk = query.currency === "XTR";
    const amountOk = Number(query.total_amount) === numValue(fields.stars);
    ok = !!invoice && pending && notExpired && currencyOk && amountOk;
    if (!ok) errorMessage = "Не удалось проверить счёт. Создай новый.";
  } catch (error) { console.error("Pre-checkout validation failed", error); }
  await telegramApi(env, "answerPreCheckoutQuery", {
    pre_checkout_query_id: query.id,
    ok,
    ...(ok ? {} : { error_message: errorMessage })
  });
}
async function settleSuccessfulPayment(message, env) {
  const payment = message?.successful_payment;
  if (!payment || payment.currency !== "XTR") return;
  const payload = String(payment.invoice_payload || "");
  if (!payload) return;
  const { project, accessToken } = await firebaseContext(env);
  const invoicePath = `subscriptionInvoices/${payload}`;
  const invoice = await getDoc(project, invoicePath, accessToken);
  if (!invoice || strField(invoice, "status") !== "pending") return;
  const fields = invoice.fields || {};
  const uid = strField(invoice, "uid");
  const tier = strField(invoice, "tier").toLowerCase();
  const stars = numValue(fields.stars);
  if (!uid || !["vip", "prime", "suprime"].includes(tier) || Number(payment.total_amount) !== stars) return;
  const profile = await getDoc(project, `users/${uid}`, accessToken);
  if (!profile?.updateTime) throw new Error("Профиль игрока для оплаты не найден.");
  const subscriptionPath = `subscriptions/${uid}`;
  const subscriptionDoc = await getDoc(project, subscriptionPath, accessToken);
  const current = activeSubscriptionFromDoc(subscriptionDoc);
  if (current && rankTier(current.tier) > rankTier(tier)) throw new Error("Оплачен тариф ниже уже активного.");
  const now = Date.now();
  const thirtyDays = 30 * 24 * 60 * 60 * 1000;
  let startedAt = now, expiresAt = now + thirtyDays;
  if (current && current.tier === tier) { startedAt = current.startedAt || now; expiresAt = current.expiresAt + thirtyDays; }
  else if (current && rankTier(current.tier) < rankTier(tier)) { startedAt = current.startedAt || now; expiresAt = current.expiresAt; }
  const base = firestoreBase(project);
  const subscriptionFields = {
    tier: firestoreString(tier), startedAt: firestoreNumber(startedAt), expiresAt: firestoreNumber(expiresAt),
    source: firestoreString("telegram-stars"), paymentChargeId: firestoreString(payment.telegram_payment_charge_id || "")
  };
  const subscriptionUpdate = {
    update: { name: firestoreDocumentName(project, subscriptionPath), fields: subscriptionFields },
    updateMask: { fieldPaths: Object.keys(subscriptionFields) },
    currentDocument: subscriptionDoc?.updateTime ? { updateTime: subscriptionDoc.updateTime } : { exists: false }
  };
  const invoiceUpdate = {
    update: { name: firestoreDocumentName(project, invoicePath), fields: {
      status: firestoreString("paid"), paidAt: firestoreNumber(now),
      telegramPaymentChargeId: firestoreString(payment.telegram_payment_charge_id || "")
    } },
    updateMask: { fieldPaths: ["status", "paidAt", "telegramPaymentChargeId"] },
    currentDocument: { updateTime: invoice.updateTime }
  };
  const committed = await firestoreCommit(project, [invoiceUpdate, subscriptionUpdate], accessToken);
  if (!committed.ok) {
    const latest = await getDoc(project, invoicePath, accessToken);
    if (strField(latest, "status") === "paid") return;
    throw new Error("Не удалось подтвердить подписку в Firestore; Telegram повторит уведомление.");
  }
  if (message.chat?.id) await sendTelegramMessage(env, message.chat.id, `✅ Подписка ${tier.toUpperCase()} активирована в CaseUp на 30 дней.`);
}

async function claimDailyBonus(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const uid = await verifyFirebaseUser(idToken);
  const { project, accessToken } = await firebaseContext(env);
  const profile = await getDoc(project, `users/${uid}`, accessToken);
  if (!profile || !profile.updateTime) return reply({ error: "Профиль CaseUp не найден." }, 404);
  const telegramUserId = strField(profile, "telegramUserId");
  if (!telegramUserId) return reply({ ok: false, code: "telegram_not_linked", error: "Сначала привяжи Telegram к профилю CaseUp." }, 409);
  let member;
  try {
    member = await telegramApi(env, "getChatMember", { chat_id: "@Caseupup", user_id: Number(telegramUserId) });
  } catch (error) {
    console.error("Telegram membership check failed:", error);
    return reply({ error: "Не удалось проверить подписку на @Caseupup. Проверь, что бот добавлен в канал и имеет право проверять участников, затем попробуй ещё раз.", code: "telegram_check_failed" }, 503);
  }
  const isMember = ["creator", "administrator", "member"].includes(member.status) || (member.status === "restricted" && member.is_member === true);
  if (!isMember) return reply({ ok: false, code: "not_subscribed", error: "Ты пока не подписан на канал @Caseupup." }, 403);

  const stateFields = profile.fields?.state?.mapValue?.fields || {};
  const oldBalance = balanceField(profile);
  const oldBonusAt = numValue(stateFields.bonusAt);
  const now = Date.now();
  const subscriptionDoc = await getDoc(project, `subscriptions/${uid}`, accessToken);
  const active = activeSubscriptionFromDoc(subscriptionDoc);
  const tier = active?.tier || null;
  const cooldownMs = tier === "suprime" ? 6 * 60 * 60 * 1000 : (tier === "vip" || tier === "prime") ? 12 * 60 * 60 * 1000 : 24 * 60 * 60 * 1000;
  const minBonus = tier === "suprime" ? 500 : tier === "prime" ? 250 : tier === "vip" ? 100 : 50;
  const maxBonus = tier === "suprime" ? 2500 : tier === "prime" ? 1000 : tier === "vip" ? 600 : 300;
  const cooldown = cooldownMs - (now - oldBonusAt);
  if (cooldown > 0) return reply({ ok: false, code: "cooldown", remainingMs: cooldown, error: "Следующий бонус ещё не доступен." }, 429);
  if (!Number.isSafeInteger(oldBalance) || oldBalance < 0 || !Number.isSafeInteger(oldBalance + maxBonus)) return reply({ error: "Баланс профиля некорректен." }, 409);
  const amount = minBonus + Math.floor(Math.random() * (maxBonus - minBonus + 1));
  const newBalance = oldBalance + amount;
  const base = firestoreBase(project);
  const commit = await fetch(`${base}:commit`, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ writes: [{
      update: { name: firestoreDocumentName(project, `users/${uid}`), fields: { state: { mapValue: { fields: {
        balance: { integerValue: String(newBalance) },
        bonusAt: { doubleValue: String(now) }
      } } } } },
      updateMask: { fieldPaths: ["state.balance", "state.bonusAt"] },
      currentDocument: { updateTime: profile.updateTime }
    }] })
  });
  const result = await commit.json().catch(() => ({}));
  if (!commit.ok) return reply({ error: "Баланс одновременно изменился. Обнови CaseUp и попробуй ещё раз." }, 409);
  return reply({ ok: true, amount, balance: newBalance, bonusAt: now });
}

function moscowDayKey(timestamp = Date.now()) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Europe/Moscow", year: "numeric", month: "2-digit", day: "2-digit"
  }).formatToParts(new Date(timestamp));
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}
function transferDailyLimit(tier) {
  if (tier === "suprime") return null;
  if (tier === "prime") return 25000;
  if (tier === "vip") return 15000;
  return 5000;
}
async function transferAps(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const idToken = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!idToken) return reply({ error: "Необходим вход в CaseUp." }, 401);
  const body = await request.json().catch(() => ({}));
  const amount = body.amount;
  const username = String(body.username || "").trim().replace(/^@/, "");
  if (!Number.isSafeInteger(amount) || amount <= 0) return reply({ error: "Укажи целое количество апов больше нуля." }, 400);
  if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return reply({ error: "Некорректный юзернейм." }, 400);

  const senderUid = await verifyFirebaseUser(idToken);
  const { project, accessToken } = await firebaseContext(env);
  const name = await getDoc(project, `usernames/${encodeURIComponent(username.toLowerCase())}`, accessToken);
  const recipientUid = strField(name, "uid");
  if (!recipientUid) return reply({ error: "Игрок с таким юзернеймом не найден." }, 404);
  if (recipientUid === senderUid) return reply({ error: "Нельзя передать апы самому себе." }, 400);

  const [sender, recipient, subscriptionDoc] = await Promise.all([
    getDoc(project, `users/${senderUid}`, accessToken),
    getDoc(project, `users/${recipientUid}`, accessToken),
    getDoc(project, `subscriptions/${senderUid}`, accessToken)
  ]);
  if (!sender || !recipient || !sender.updateTime || !recipient.updateTime) return reply({ error: "Не удалось найти оба профиля." }, 404);
  if (!strField(sender, "username")) return reply({ error: "У отправителя не найден игровой логин." }, 409);

  const senderBalance = balanceField(sender), recipientBalance = balanceField(recipient);
  if (!Number.isSafeInteger(senderBalance) || !Number.isSafeInteger(recipientBalance) || senderBalance < 0 || recipientBalance < 0 || senderBalance < amount) {
    return reply({ error: "На балансе недостаточно апов или данные баланса некорректны." }, 409);
  }
  if (!Number.isSafeInteger(recipientBalance + amount)) return reply({ error: "У получателя слишком большой баланс для этого перевода." }, 409);

  const active = activeSubscriptionFromDoc(subscriptionDoc);
  const tier = active?.tier || "none";
  const limit = transferDailyLimit(tier);
  const now = Date.now();
  const dayKey = moscowDayKey(now);
  const resetAt = Date.parse(`${dayKey}T21:00:00.000Z`);
  const usagePath = `transferUsage/${senderUid}`;
  const usageDoc = await getDoc(project, usagePath, accessToken);
  const sameDay = strField(usageDoc, "dayKey") === dayKey;
  const used = sameDay ? Math.max(0, numValue(usageDoc?.fields?.used)) : 0;

  if (limit !== null && used + amount > limit) {
    const remaining = Math.max(0, limit - used);
    return reply({
      error: `Дневной лимит передачи — ${limit.toLocaleString("ru-RU")} апов. Сегодня осталось ${remaining.toLocaleString("ru-RU")}.`,
      code: "daily_transfer_limit", used, limit, remaining, resetAt, tier
    }, 429);
  }

  const newUsed = used + amount;
  const usageFields = {
    dayKey: firestoreString(dayKey),
    used: { integerValue: String(newUsed) },
    updatedAt: firestoreNumber(now)
  };
  const usageWrite = {
    update: { name: firestoreDocumentName(project, usagePath), fields: usageFields },
    updateMask: { fieldPaths: Object.keys(usageFields) },
    currentDocument: usageDoc?.updateTime ? { updateTime: usageDoc.updateTime } : { exists: false }
  };
  const writes = [
    {
      update: { name: firestoreDocumentName(project, `users/${senderUid}`), fields: { state: { mapValue: { fields: { balance: { integerValue: String(senderBalance - amount) } } } } } },
      updateMask: { fieldPaths: ["state.balance"] },
      currentDocument: { updateTime: sender.updateTime }
    },
    {
      update: { name: firestoreDocumentName(project, `users/${recipientUid}`), fields: { state: { mapValue: { fields: { balance: { integerValue: String(recipientBalance + amount) } } } } } },
      updateMask: { fieldPaths: ["state.balance"] },
      currentDocument: { updateTime: recipient.updateTime }
    },
    usageWrite
  ];
  const commit = await firestoreCommit(project, writes, accessToken);
  if (!commit.ok) {
    const code = String(commit.data?.error?.status || `HTTP_${commit.status}`).slice(0, 60);
    const detail = String(commit.data?.error?.message || "Firestore не принял запись.").slice(0, 240);
    const isConflict = commit.status === 409 || code === "ABORTED" || code === "FAILED_PRECONDITION";
    return reply({
      error: isConflict ? `Данные одновременно изменились (${code}). Обнови CaseUp и попробуй ещё раз.` : `Ошибка Firestore (${code}): ${detail}`,
      code: isConflict ? "write_conflict" : "firestore_error"
    }, isConflict ? 409 : 500);
  }
  return reply({
    ok: true, amount, balance: senderBalance - amount, used: newUsed,
    limit, remaining: limit === null ? null : Math.max(0, limit - newUsed),
    resetAt, tier
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/telegram/webhook" && request.method === "POST") {
      try { return await handleTelegramWebhook(request, env); }
      catch (e) { console.error("Telegram webhook error", e); return new Response("Webhook error", { status: 500 }); }
    }
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "POST") return reply({ error: "Используй POST." }, 405);
    try {
      if (url.pathname === "/telegram/link/create") return await createTelegramLink(request, env);
      if (url.pathname === "/subscriptions/invoice") return await createSubscriptionInvoice(request, env);
      if (url.pathname === "/subscriptions/status") return await subscriptionStatus(request, env);
      if (url.pathname === "/subscriptions/owner-grant") return await ownerGrantSuprime(request, env);
      if (url.pathname === "/owner/grant-aps") return await ownerGrantAps(request, env);
      if (url.pathname === "/bonus/claim") return await claimDailyBonus(request, env);
      if (url.pathname === "/" || url.pathname === "") return await transferAps(request, env);
      return reply({ error: "Неизвестный адрес запроса." }, 404);
    } catch (e) {
      console.error("CaseUp Worker error", e);
      return reply({ error: e?.message || "Внутренняя ошибка сервера." }, 500);
    }
  }
};
