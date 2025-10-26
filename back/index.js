// back/index.js
require('dotenv').config();
const express = require('express');
const path = require('path');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const multer = require('multer');        // ⬅️ 추가: FormData 파싱용
const pool = require('./config');

const app = express();
const PORT = process.env.PORT || 5000;

// ---------- 미들웨어 ----------
app.use(cors({
  origin: true,
  credentials: true,
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// ⬅️ FormData( multipart/form-data ) 파싱
const upload = multer();

// 프론트 정적 제공
app.use(express.static(path.join(__dirname, '../front')));

// 공통 쿠키 옵션
const pubCookie = {
  httpOnly: false,          // 프런트에서 읽을 수 있게
  sameSite: 'lax',
  maxAge: 1000 * 60 * 60 * 24 * 7, // 7일
};

// ---------- 회원가입 (교체본) ----------
app.post('/api/signup', upload.none(), async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    // 중복 체크
    const [dup] = await pool.execute('SELECT id FROM users WHERE email = ?', [email]);
    if (dup.length) {
      return res.status(409).json({ error: 'User already exists' });
    }

    // 비밀번호 해시 & 저장
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.execute(
      'INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)',
      [email, hash, name]
    );

    // 쿠키(프런트에서 읽을 수 있게 httpOnly=false 옵션이어야 함)
    res.cookie('user_name', name, pubCookie);
    res.cookie('user_email', email, pubCookie);

    // 요청 타입 판별
    const ct = (req.headers['content-type'] || '').toLowerCase();
    const isForm =
      ct.includes('application/x-www-form-urlencoded') || ct.includes('multipart/form-data');

    if (isForm) {
      // ✅ Form 제출: 브라우저에서 localStorage 저장 → 마이페이지로 이동
      const safeName = JSON.stringify(name);
      const safeEmail = JSON.stringify(email);
      return res
        .status(200)
        .send(`<!doctype html><meta charset="utf-8"><script>
try{
  localStorage.setItem('rp_auth','true');
  localStorage.setItem('rp_name', ${safeName});
  localStorage.setItem('rp_email', ${safeEmail});
}catch(e){}
location.replace('/mypage.html');
</script>`);
    }

    // ✅ fetch(JSON) 제출: JSON으로 응답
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


// ---------- 로그인 (교체본) ----------
app.post('/api/login', upload.none(), async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    // 이메일로 사용자 조회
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

    // 쿠키(옵션은 기존 pubCookie 사용)
    res.cookie('user_name', user.name || '', pubCookie);
    res.cookie('user_email', email, pubCookie);

    // 요청이 Form 전송인지 판단
    const ct = (req.headers['content-type'] || '');
    const isForm = ct.includes('application/x-www-form-urlencoded') || ct.includes('multipart/form-data');

    if (isForm) {
      // ✅ Form 제출로 로그인한 경우: localStorage에 값 저장 후 리다이렉트
      const safeName  = JSON.stringify(user.name || '');  // XSS 안전 문자열화
      const safeEmail = JSON.stringify(email);

      return res
        .status(200)
        .send(`<!doctype html>
<html lang="ko"><head><meta charset="utf-8"/></head>
<body>
<script>
  try {
    localStorage.setItem('rp_auth', 'true');
    localStorage.setItem('rp_name', ${safeName});
    localStorage.setItem('rp_email', ${safeEmail});
  } catch (e) { /* noop */ }
  location.replace('/mypage.html');
</script>
</body></html>`);
    }

    // ✅ fetch(JSON) 방식: 프론트에서 localStorage 저장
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
  res.clearCookie('user_name', { sameSite: 'lax' });
  res.clearCookie('user_email', { sameSite: 'lax' });
  return res.redirect('/login.html');
});

// ---------- 루트 ----------
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, '../front/index.html'));
});

app.listen(PORT, () => {
  console.log(`✅ Server running: http://localhost:${PORT}`);
});
