import { neon } from '@neondatabase/serverless';
import bcrypt from 'bcryptjs';
import { SignJWT } from 'jose';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ message: 'Метод не разрешён' });
  }

  const { username, password, remember } = req.body || {};

  if (!username || !password) {
    return res.status(400).json({ message: 'Введите имя аккаунта и пароль' });
  }

  if (username.length < 3 || password.length < 6) {
    return res.status(400).json({ message: 'Логин от 3 символов, пароль от 6' });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);

    // Автоматически создаём таблицу при первом запросе, если её ещё нет
    await sql`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(64) UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `;

    // Ищем пользователя в БД
    const users = await sql`
      SELECT id, username, password_hash FROM users WHERE username = ${username} LIMIT 1;
    `;

    let user = users[0];
    let statusCode = 200;
    let message = 'Вход выполнен успешно';

    if (!user) {
      // Регистрируем нового пользователя
      const passwordHash = await bcrypt.hash(password, 12);
      const inserted = await sql`
        INSERT INTO users (username, password_hash)
        VALUES (${username}, ${passwordHash})
        RETURNING id, username;
      `;
      user = inserted[0];
      statusCode = 201;
      message = 'Новый аккаунт создан и выполнен вход';
    } else {
      // Проверяем пароль существующего пользователя
      const isPasswordValid = await bcrypt.compare(password, user.password_hash);
      if (!isPasswordValid) {
        return res.status(401).json({ message: 'Неверное имя аккаунта или пароль' });
      }
    }

    // Создаём JWT-токен для сессии
    const secret = new TextEncoder().encode(process.env.JWT_SECRET || 'change-me-in-vercel-env');
    const maxAge = remember ? 60 * 60 * 24 * 30 : 60 * 60 * 24; // 30 дней или 1 день

    const token = await new SignJWT({ sub: String(user.id), username: user.username })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuedAt()
      .setExpirationTime(remember ? '30d' : '1d')
      .sign(secret);

    res.setHeader(
      'Set-Cookie',
      `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`
    );

    return res.status(statusCode).json({
      message,
      user: { id: user.id, username: user.username }
    });
  } catch (error) {
    console.error('Auth error:', error);
    return res.status(500).json({ message: 'Ошибка сервера при работе с базой данных' });
  }
}