const COOKIE_NAME = 'skyxx_session';
const SESSION_TTL_SEC = 60 * 60 * 24 * 30; // 30 дней
const VALID_CURRENCIES = new Set(['₽', '$', '€', '₴']);

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders
    }
  });
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const arr = new Uint8Array(hex.length / 2);
  for (let i = 0; i < arr.length; i++) {
    arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return arr;
}

function base64UrlEncode(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecodeToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function timingSafeEqual(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(String(a ?? ''));
  const bb = enc.encode(String(b ?? ''));
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `${bytesToHex(salt)}:${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, hashHex] = String(stored || '').split(':');
  if (!saltHex || !hashHex) return false;
  const computed = await hashPassword(password, saltHex);
  return timingSafeEqual(computed, `${saltHex}:${hashHex}`);
}

async function getHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function signSession(payload, secret) {
  const data = base64UrlEncode(JSON.stringify(payload));
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return `${data}.${base64UrlEncode(sig)}`;
}

async function verifySession(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  try {
    const key = await getHmacKey(secret);
    const sigBytes = base64UrlDecodeToBytes(sig);
    const valid = await crypto.subtle.verify('HMAC', key, sigBytes, new TextEncoder().encode(data));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(data)));
    if (!payload || !payload.u || (payload.exp && Date.now() > payload.exp)) return null;
    return { username: payload.u, isAdmin: Boolean(payload.a) };
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return rest.join('=');
  }
  return null;
}

function buildSessionCookie(token, isHttps, maxAge = SESSION_TTL_SEC) {
  const secure = isHttps ? '; Secure' : '';
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function randomId(prefix) {
  return `${prefix}_${Date.now().toString(36)}_${bytesToHex(crypto.getRandomValues(new Uint8Array(4)))}`;
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

async function getBootstrapData(db, user) {
  const [settingsRes, postsRes, postLikesRes, commentsRes, commentLikesRes] = await db.batch([
    db.prepare(`SELECT key, value FROM settings`),
    db.prepare(`SELECT * FROM posts ORDER BY created_at DESC`),
    db.prepare(`SELECT post_id, username FROM post_likes`),
    db.prepare(`SELECT * FROM comments ORDER BY created_at ASC`),
    db.prepare(`SELECT comment_id, username FROM comment_likes`)
  ]);

  const settingsMap = {};
  for (const row of settingsRes.results || []) {
    settingsMap[row.key] = row.value;
  }

  const postLikesMap = new Map();
  for (const row of postLikesRes.results || []) {
    if (!postLikesMap.has(row.post_id)) postLikesMap.set(row.post_id, []);
    postLikesMap.get(row.post_id).push(row.username);
  }

  const commentLikesMap = new Map();
  for (const row of commentLikesRes.results || []) {
    if (!commentLikesMap.has(row.comment_id)) commentLikesMap.set(row.comment_id, []);
    commentLikesMap.get(row.comment_id).push(row.username);
  }

  const topCommentsByPost = new Map();
  const commentById = new Map();
  const rawComments = commentsRes.results || [];

  for (const c of rawComments) {
    if (!c.parent_id) {
      const item = {
        id: c.id,
        postId: c.post_id,
        author: c.author,
        isAdmin: Boolean(c.is_admin),
        text: c.text,
        createdAt: c.created_at,
        likes: commentLikesMap.get(c.id) || [],
        replies: []
      };
      commentById.set(c.id, item);
      if (!topCommentsByPost.has(c.post_id)) topCommentsByPost.set(c.post_id, []);
      topCommentsByPost.get(c.post_id).push(item);
    }
  }

  for (const c of rawComments) {
    if (c.parent_id && commentById.has(c.parent_id)) {
      commentById.get(c.parent_id).replies.push({
        id: c.id,
        postId: c.post_id,
        parentId: c.parent_id,
        replyToUser: c.reply_to_user || null,
        author: c.author,
        isAdmin: Boolean(c.is_admin),
        text: c.text,
        createdAt: c.created_at,
        likes: commentLikesMap.get(c.id) || []
      });
    }
  }

  const posts = (postsRes.results || []).map(p => {
    let images = [];
    try {
      const parsed = JSON.parse(p.images || '[]');
      if (Array.isArray(parsed)) images = parsed;
    } catch {}
    return {
      id: p.id,
      type: p.type,
      title: p.title,
      price: p.price || '',
      currency: VALID_CURRENCIES.has(p.currency) ? p.currency : '₽',
      link: p.link || '',
      description: p.description,
      images,
      createdAt: p.created_at,
      likes: postLikesMap.get(p.id) || [],
      comments: topCommentsByPost.get(p.id) || []
    };
  });

  return {
    user,
    settings: {
      tgUsername: settingsMap.tg_username || 'dolboyeb'
    },
    posts
  };
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const url = new URL(request.url);
  const isHttps = url.protocol === 'https:';
  const method = request.method.toUpperCase();
  const segments = Array.isArray(params.path) ? params.path : (params.path ? [params.path] : []);
  const route = '/' + segments.join('/');

  if (!env.DB) {
    return json({ error: 'База данных D1 (binding DB) не подключена в Cloudflare.' }, 500);
  }
  if (!env.SESSION_SECRET) {
    return json({ error: 'Не задан секрет SESSION_SECRET в настройках Cloudflare.' }, 500);
  }

  const sessionToken = getCookie(request, COOKIE_NAME);
  const user = await verifySession(sessionToken, env.SESSION_SECRET);

  try {
    // GET /api/bootstrap
    if (method === 'GET' && route === '/bootstrap') {
      const data = await getBootstrapData(env.DB, user);
      return json(data);
    }

    // POST /api/auth/login
    if (method === 'POST' && route === '/auth/login') {
      const body = await readBody(request);
      const login = String(body.login || '').trim();
      const password = String(body.password || '');

      if (!login || !password) {
        return json({ error: 'Введите логин и пароль.' }, 400);
      }

      // Проверка администратора через секреты Cloudflare
      if (env.ADMIN_LOGIN && env.ADMIN_PASSWORD) {
        const isAdminLogin = timingSafeEqual(login, env.ADMIN_LOGIN);
        const isAdminPass = timingSafeEqual(password, env.ADMIN_PASSWORD);
        if (isAdminLogin && isAdminPass) {
          const authUser = { username: env.ADMIN_LOGIN, isAdmin: true };
          const token = await signSession(
            { u: authUser.username, a: true, exp: Date.now() + SESSION_TTL_SEC * 1000 },
            env.SESSION_SECRET
          );
          return json({ user: authUser }, 200, {
            'Set-Cookie': buildSessionCookie(token, isHttps)
          });
        }
      }

      // Проверка обычного пользователя в D1
      const row = await env.DB
        .prepare(`SELECT username, password_hash FROM users WHERE username = ? COLLATE NOCASE`)
        .bind(login)
        .first();

      if (!row || !(await verifyPassword(password, row.password_hash))) {
        return json({ error: 'Неверный логин или пароль.' }, 401);
      }

      const authUser = { username: row.username, isAdmin: false };
      const token = await signSession(
        { u: authUser.username, a: false, exp: Date.now() + SESSION_TTL_SEC * 1000 },
        env.SESSION_SECRET
      );
      return json({ user: authUser }, 200, {
        'Set-Cookie': buildSessionCookie(token, isHttps)
      });
    }

    // POST /api/auth/register
    if (method === 'POST' && route === '/auth/register') {
      const body = await readBody(request);
      const login = String(body.login || '').trim();
      const password = String(body.password || '');

      if (login.length < 3 || login.length > 24) {
        return json({ error: 'Логин должен быть от 3 до 24 символов.' }, 400);
      }
      if (!/^[a-zA-Z0-9а-яА-ЯёЁ._-]+$/.test(login)) {
        return json({ error: 'Логин содержит недопустимые символы.' }, 400);
      }
      if (password.length < 4 || password.length > 100) {
        return json({ error: 'Пароль должен быть от 4 символов.' }, 400);
      }

      if (env.ADMIN_LOGIN && login.toLowerCase() === env.ADMIN_LOGIN.toLowerCase()) {
        return json({ error: 'Этот логин уже занят.' }, 409);
      }

      const existing = await env.DB
        .prepare(`SELECT id FROM users WHERE username = ? COLLATE NOCASE`)
        .bind(login)
        .first();

      if (existing) {
        return json({ error: 'Этот логин уже занят.' }, 409);
      }

      const passwordHash = await hashPassword(password);
      await env.DB
        .prepare(`INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)`)
        .bind(login, passwordHash, Date.now())
        .run();

      const authUser = { username: login, isAdmin: false };
      const token = await signSession(
        { u: authUser.username, a: false, exp: Date.now() + SESSION_TTL_SEC * 1000 },
        env.SESSION_SECRET
      );
      return json({ user: authUser }, 201, {
        'Set-Cookie': buildSessionCookie(token, isHttps)
      });
    }

    // POST /api/auth/logout
    if (method === 'POST' && route === '/auth/logout') {
      return json({ ok: true }, 200, {
        'Set-Cookie': buildSessionCookie('', isHttps, 0)
      });
    }

    // PUT /api/settings (Admin)
    if (method === 'PUT' && route === '/settings') {
      if (!user || !user.isAdmin) return json({ error: 'Только для администратора.' }, 403);
      const body = await readBody(request);
      const cleaned = String(body.tgUsername || '')
        .trim()
        .replace(/^https?:\/\/t\.me\//i, '')
        .replace(/^@/, '')
        .trim();

      if (!cleaned) return json({ error: 'Введите корректный юзернейм Telegram.' }, 400);

      await env.DB
        .prepare(`INSERT INTO settings (key, value) VALUES ('tg_username', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
        .bind(cleaned)
        .run();

      return json({ tgUsername: cleaned });
    }

    // POST /api/posts (Admin)
    if (method === 'POST' && route === '/posts') {
      if (!user || !user.isAdmin) return json({ error: 'Только для администратора.' }, 403);
      const body = await readBody(request);
      const type = body.type === 'post' ? 'post' : 'project';
      const title = String(body.title || '').trim();
      const price = String(body.price || '').trim();
      const currency = VALID_CURRENCIES.has(body.currency) ? body.currency : '₽';
      const link = String(body.link || '').trim();
      const description = String(body.description || '').trim();
      const images = Array.isArray(body.images) ? body.images.filter(x => typeof x === 'string') : [];

      if (!title || !description) {
        return json({ error: 'Заполните название и описание.' }, 400);
      }

      const imagesJson = JSON.stringify(images);
      if (imagesJson.length > 900000) {
        return json({ error: 'Слишком большой суммарный размер фото (лимит ~900 КБ на пост).' }, 413);
      }

      const id = randomId('p');
      const createdAt = Date.now();

      await env.DB
        .prepare(`INSERT INTO posts (id, type, title, price, currency, link, description, images, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(id, type, title, price, currency, link, description, imagesJson, createdAt)
        .run();

      return json({
        post: { id, type, title, price, currency, link, description, images, createdAt, likes: [], comments: [] }
      }, 201);
    }

    // PUT /api/posts/:id (Admin)
    if (method === 'PUT' && segments.length === 2 && segments[0] === 'posts') {
      if (!user || !user.isAdmin) return json({ error: 'Только для администратора.' }, 403);
      const postId = segments[1];
      const body = await readBody(request);
      const type = body.type === 'post' ? 'post' : 'project';
      const title = String(body.title || '').trim();
      const price = String(body.price || '').trim();
      const currency = VALID_CURRENCIES.has(body.currency) ? body.currency : '₽';
      const link = String(body.link || '').trim();
      const description = String(body.description || '').trim();
      const images = Array.isArray(body.images) ? body.images.filter(x => typeof x === 'string') : [];

      if (!title || !description) {
        return json({ error: 'Заполните название и описание.' }, 400);
      }

      const imagesJson = JSON.stringify(images);
      if (imagesJson.length > 900000) {
        return json({ error: 'Слишком большой суммарный размер фото (лимит ~900 КБ на пост).' }, 413);
      }

      await env.DB
        .prepare(`UPDATE posts SET type = ?, title = ?, price = ?, currency = ?, link = ?, description = ?, images = ? WHERE id = ?`)
        .bind(type, title, price, currency, link, description, imagesJson, postId)
        .run();

      return json({ ok: true });
    }

    // DELETE /api/posts/:id (Admin)
    if (method === 'DELETE' && segments.length === 2 && segments[0] === 'posts') {
      if (!user || !user.isAdmin) return json({ error: 'Только для администратора.' }, 403);
      const postId = segments[1];

      await env.DB.batch([
        env.DB.prepare(`DELETE FROM comment_likes WHERE comment_id IN (SELECT id FROM comments WHERE post_id = ?)`).bind(postId),
        env.DB.prepare(`DELETE FROM comments WHERE post_id = ?`).bind(postId),
        env.DB.prepare(`DELETE FROM post_likes WHERE post_id = ?`).bind(postId),
        env.DB.prepare(`DELETE FROM posts WHERE id = ?`).bind(postId)
      ]);

      return json({ ok: true });
    }

    // POST /api/posts/:id/like (Auth)
    if (method === 'POST' && segments.length === 3 && segments[0] === 'posts' && segments[2] === 'like') {
      if (!user) return json({ error: 'Требуется авторизация.' }, 401);
      const postId = segments[1];

      const existing = await env.DB
        .prepare(`SELECT 1 FROM post_likes WHERE post_id = ? AND username = ?`)
        .bind(postId, user.username)
        .first();

      if (existing) {
        await env.DB
          .prepare(`DELETE FROM post_likes WHERE post_id = ? AND username = ?`)
          .bind(postId, user.username)
          .run();
      } else {
        await env.DB
          .prepare(`INSERT OR IGNORE INTO post_likes (post_id, username) VALUES (?, ?)`)
          .bind(postId, user.username)
          .run();
      }

      const res = await env.DB
        .prepare(`SELECT username FROM post_likes WHERE post_id = ?`)
        .bind(postId)
        .all();

      return json({ likes: (res.results || []).map(r => r.username) });
    }

    // POST /api/posts/:id/comments (Auth)
    if (method === 'POST' && segments.length === 3 && segments[0] === 'posts' && segments[2] === 'comments') {
      if (!user) return json({ error: 'Требуется авторизация.' }, 401);
      const postId = segments[1];
      const body = await readBody(request);
      const text = String(body.text || '').replace(/\r\n/g, '\n').trim();
      let parentId = body.parentId ? String(body.parentId) : null;
      let replyToUser = body.replyToUser ? String(body.replyToUser).trim() : null;

      if (!text) return json({ error: 'Пустой комментарий.' }, 400);
      if (text.length > 2000) return json({ error: 'Комментарий слишком длинный (макс. 2000 символов).' }, 400);

      // Вложенность строго 1 уровень: если отвечают на ответ, крепим к корневому комментарию
      if (parentId) {
        const parentRow = await env.DB
          .prepare(`SELECT id, parent_id, author FROM comments WHERE id = ? AND post_id = ?`)
          .bind(parentId, postId)
          .first();

        if (!parentRow) {
          parentId = null;
          replyToUser = null;
        } else {
          if (!replyToUser) replyToUser = parentRow.author;
          if (parentRow.parent_id) parentId = parentRow.parent_id;
        }
      }

      const id = randomId('c');
      const createdAt = Date.now();

      await env.DB
        .prepare(`INSERT INTO comments (id, post_id, parent_id, reply_to_user, author, is_admin, text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(id, postId, parentId, replyToUser, user.username, user.isAdmin ? 1 : 0, text, createdAt)
        .run();

      return json({
        comment: {
          id,
          postId,
          parentId,
          replyToUser,
          author: user.username,
          isAdmin: user.isAdmin,
          text,
          createdAt,
          likes: [],
          replies: []
        }
      }, 201);
    }

    // DELETE /api/comments/:id (Author or Admin)
    if (method === 'DELETE' && segments.length === 2 && segments[0] === 'comments') {
      if (!user) return json({ error: 'Требуется авторизация.' }, 401);
      const commentId = segments[1];

      const row = await env.DB
        .prepare(`SELECT id, author FROM comments WHERE id = ?`)
        .bind(commentId)
        .first();

      if (!row) return json({ error: 'Комментарий не найден.' }, 404);
      if (!user.isAdmin && row.author !== user.username) {
        return json({ error: 'Нет прав на удаление.' }, 403);
      }

      await env.DB.batch([
        env.DB.prepare(`DELETE FROM comment_likes WHERE comment_id = ? OR comment_id IN (SELECT id FROM comments WHERE parent_id = ?)`).bind(commentId, commentId),
        env.DB.prepare(`DELETE FROM comments WHERE parent_id = ?`).bind(commentId),
        env.DB.prepare(`DELETE FROM comments WHERE id = ?`).bind(commentId)
      ]);

      return json({ ok: true });
    }

    // POST /api/comments/:id/like (Auth)
    if (method === 'POST' && segments.length === 3 && segments[0] === 'comments' && segments[2] === 'like') {
      if (!user) return json({ error: 'Требуется авторизация.' }, 401);
      const commentId = segments[1];

      const existing = await env.DB
        .prepare(`SELECT 1 FROM comment_likes WHERE comment_id = ? AND username = ?`)
        .bind(commentId, user.username)
        .first();

      if (existing) {
        await env.DB
          .prepare(`DELETE FROM comment_likes WHERE comment_id = ? AND username = ?`)
          .bind(commentId, user.username)
          .run();
      } else {
        await env.DB
          .prepare(`INSERT OR IGNORE INTO comment_likes (comment_id, username) VALUES (?, ?)`)
          .bind(commentId, user.username)
          .run();
      }

      const res = await env.DB
        .prepare(`SELECT username FROM comment_likes WHERE comment_id = ?`)
        .bind(commentId)
        .all();

      return json({ likes: (res.results || []).map(r => r.username) });
    }

    return json({ error: 'Маршрут не найден.' }, 404);
  } catch (err) {
    return json({ error: err?.message || 'Внутренняя ошибка сервера.' }, 500);
  }
}
