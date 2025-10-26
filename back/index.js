// back/index.js
require('dotenv').config();
const express = require('express');
const path = require('path');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const multer = require('multer');
const pool = require('./config');

const app = express();
const PORT = process.env.PORT || 5000;
const isProd = process.env.NODE_ENV === 'production';

// ---------- 미들웨어 ----------
app.use(cors({
  origin: true,          // 요청 Origin 그대로 허용
  credentials: true,     // 쿠키 등 인증정보 허용
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// multipart/form-data 파싱
const upload = multer();

// 프론트 정적 제공 (캐시 약하게)
app.use(express.static(
  path.join(__dirname, '../front'),
  { maxAge: '1h', extensions: ['html'] }
));

// 공통 쿠키 옵션 (프런트에서 읽어야 하므로 httpOnly: false)
const pubCookie = {
  httpOnly: false,
  sameSite: 'lax',
  path: '/',                     // ✅ 모든 경로에서 쿠키 접근 가능
  secure: isProd,                // ✅ 배포환경에서만 Secure
  maxAge: 1000 * 60 * 60 * 24 * 7, // 7일
};

// ---------- 회원가입 ----------
app.post('/api/signup', upload.none(), async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    // 중복 체크
    const [dup] = await pool.execute(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );
    if (dup.length) {
      return res.status(409).json({ error: 'User already exists' });
    }

    // 비밀번호 해시 & 저장
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.execute(
      'INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)',
      [email, hash, name]
    );

    // 쿠키 설정
    res.cookie('user_name', name, pubCookie);
    res.cookie('user_email', email, pubCookie);

    // 요청 타입(Form or JSON) 판별
    const ct = (req.headers['content-type'] || '').toLowerCase();
    const isForm = ct.includes('application/x-www-form-urlencoded')
                || ct.includes('multipart/form-data');

    if (isForm) {
      // ✅ Form 제출: localStorage 저장 후 마이페이지로 이동
      const safeName  = JSON.stringify(name);
      const safeEmail = JSON.stringify(email);
      res.status(200).type('html').send(`<!doctype html><meta charset="utf-8"><script>
try{
  localStorage.setItem('rp_auth','true');
  localStorage.setItem('rp_name', ${safeName});
  localStorage.setItem('rp_email', ${safeEmail});
}catch(e){}
location.replace('/mypagenew.html');
</script>`);
      return;
    }

    // ✅ fetch(JSON) 제출: JSON 응답
    return res.status(201).json({
      id: result.insertId,
      name,
      email,
      message: 'Signup successful'
    });

  } catch (e) {
    console.error('[/api/signup] error:', e);
    return res.status(500).json({ error: 'Server error' });
  }
});

// ---------- 로그인 ----------
app.post('/api/login', upload.none(), async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const [rows] = await pool.execute(
      'SELECT id, name, password_hash FROM users WHERE email = ?',
      [email]
    );
    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = rows[0];

    // 비밀번호 검증
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // 쿠키 설정
    res.cookie('user_name', user.name || '', pubCookie);
    res.cookie('user_email', email, pubCookie);

    // 요청 타입(Form or JSON) 판별
    const ct = (req.headers['content-type'] || '').toLowerCase();
    const isForm = ct.includes('application/x-www-form-urlencoded')
                || ct.includes('multipart/form-data');

    if (isForm) {
      // ✅ Form 제출: localStorage 저장 후 마이페이지로 이동
      const safeName  = JSON.stringify(user.name || '');
      const safeEmail = JSON.stringify(email);
      return res.status(200).type('html').send(`<!doctype html><meta charset="utf-8"><script>
try{
  localStorage.setItem('rp_auth','true');
  localStorage.setItem('rp_name', ${safeName});
  localStorage.setItem('rp_email', ${safeEmail});
}catch(e){}
location.replace('/mypagenew.html');
</script>`);
    }

    // ✅ fetch(JSON) 방식
    return res.json({
      id: user.id,
      name: user.name || '',
      email
    });

  } catch (e) {
    console.error('[/api/login] error:', e);
    return res.status(500).json({ error: 'Server error' });
  }
});

// ---------- 로그아웃 ----------
app.get('/api/logout', (_req, res) => {
  try {
    res.clearCookie('user_name', { sameSite: 'lax', path: '/', secure: isProd });
    res.clearCookie('user_email', { sameSite: 'lax', path: '/', secure: isProd });
  } catch (_) {}
  return res.redirect('/login.html');
});

// ---------- 루트 ----------
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, '../front/index.html'));
});

app.listen(PORT, () => {
  console.log(`✅ Server running: http://localhost:${PORT}`);
});
