import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import { db } from './src/db/db';
import { users, obfuscateHistory, transactions } from './src/db/schema';
import { eq, desc } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';

const JWT_SECRET = process.env.JWT_SECRET || 'giabao-obf-secret-key-12345';
const PORT = 3000;

import JavaScriptObfuscator from 'javascript-obfuscator';

// --- Obfuscation Helpers ---
function obfuscateJS(content: string, options: any = {}) {
  try {
    const result = JavaScriptObfuscator.obfuscate(content, {
      compact: true,
      controlFlowFlattening: true,
      controlFlowFlatteningThreshold: 0.75,
      deadCodeInjection: true,
      deadCodeInjectionThreshold: 0.4,
      debugProtection: false,
      debugProtectionInterval: 0,
      disableConsoleOutput: false,
      identifierNamesGenerator: 'hexadecimal',
      log: false,
      numbersToExpressions: true,
      renameGlobals: false,
      selfDefending: true,
      simplify: true,
      splitStrings: true,
      splitStringsChunkLength: 10,
      stringArray: true,
      stringArrayCallsTransform: true,
      stringArrayCallsTransformThreshold: 0.75,
      stringArrayEncoding: ['base64'],
      stringArrayIndexShift: true,
      stringArrayRotate: true,
      stringArrayShuffle: true,
      stringArrayWrappersCount: 2,
      stringArrayWrappersChainedCalls: true,
      stringArrayWrappersParametersMaxCount: 4,
      stringArrayWrappersType: 'function',
      stringArrayThreshold: 0.75,
      transformObjectKeys: true,
      unicodeEscapeSequence: false,
      ...options
    });
    return result.getObfuscatedCode();
  } catch (err) {
    console.error('JS Obfuscation error:', err);
    return `/* Lỗi khi làm xáo trộn JS */\n${content}`;
  }
}

function obfuscatePython(content: string) {
  // A slightly more complex Python "obfuscator" using layers of encoding and junk code
  const layers = 3;
  let current = content;
  
  for (let i = 0; i < layers; i++) {
    const encoded = Buffer.from(current).toString('base64');
    const junk1 = `_0x${Math.random().toString(16).slice(2, 8)} = "${Math.random().toString(36).substring(7)}"`;
    const junk2 = `_0x${Math.random().toString(16).slice(2, 8)} = lambda x: "".join([chr(ord(c)+0) for c in x])`;
    
    current = `# GiabaoObf Python Protected v2.4\nimport base64 as _0xB64\n${junk1}\n${junk2}\ndef _cl():\n    _p = _0xB64.b64decode("${encoded}").decode()\n    exec(_p, globals())\nif __name__ == "__main__":\n    _cl()`;
  }
  return current;
}

function obfuscateHTML(content: string) {
  // HTML Obfuscation: Convert body to a script-loaded encoded string
  const encoded = Buffer.from(content).toString('base64');
  return `<!-- GiabaoObf HTML Protected -->
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<script>
(function() {
  var _0x${Math.random().toString(16).slice(2)} = "${encoded}";
  var _0x${Math.random().toString(16).slice(2)} = "atob";
  document.open();
  document.write(window[_0x${Math.random().toString(16).slice(2)}](_0x${Math.random().toString(16).slice(2)}));
  document.close();
})();
</script>
</head>
<body>
<noscript>Please enable JavaScript to view this core.</noscript>
</body>
</html>`;
}

async function startServer() {
  const app = express();

  // Middleware
  app.use(express.json({ limit: '10mb' }));
  app.use(cookieParser());
  app.use(cors());
  app.use(
    helmet({
      contentSecurityPolicy: false, // For development and iframe preview
    })
  );

  // Authentication Middleware
  const authenticateToken = (req: any, res: any, next: any) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ message: 'Không được phép - Vui lòng đăng nhập' });

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
      if (err) return res.status(403).json({ message: 'Truy cập bị từ chối' });
      req.user = user;
      next();
    });
  };

  // --- Auth Routes ---
  app.post('/api/auth/register', async (req, res) => {
    const { username, email, password } = req.body;
    try {
      const hashedPassword = await bcrypt.hash(password, 10);
      const newUser = {
        id: uuidv4(),
        username,
        email,
        password: hashedPassword,
        balance: 0,
        createdAt: new Date(),
      };
      await db.insert(users).values(newUser);
      res.json({ message: 'Đăng ký tài khoản thành công' });
    } catch (error: any) {
      if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(400).json({ message: 'Tên người dùng hoặc Email đã tồn tại' });
      }
      res.status(500).json({ message: 'Lỗi máy chủ nội bộ' });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const { login, password } = req.body; // login can be username or email
    try {
      const user = db.select().from(users).where(eq(users.username, login)).get() ||
                   db.select().from(users).where(eq(users.email, login)).get();

      if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ message: 'Thông tin đăng nhập không chính xác' });
      }

      const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '72h' });
      res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'none' });
      res.json({ user: { id: user.id, username: user.username, email: user.email, balance: user.balance } });
    } catch (error) {
      res.status(500).json({ message: 'Lỗi máy chủ nội bộ' });
    }
  });

  app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('token');
    res.json({ message: 'Đã đăng xuất' });
  });

  app.get('/api/auth/me', authenticateToken, async (req: any, res) => {
    const user = db.select().from(users).where(eq(users.id, req.user.id)).get();
    if (!user) return res.status(404).json({ message: 'Không tìm thấy người dùng' });
    res.json({ user: { id: user.id, username: user.username, email: user.email, balance: user.balance, avatar: user.avatar } });
  });

  // --- User Routes ---
  app.post('/api/user/update', authenticateToken, async (req: any, res) => {
    const { username, password, avatar } = req.body;
    const updateData: any = {};
    if (username) updateData.username = username;
    if (avatar) updateData.avatar = avatar;
    if (password) updateData.password = await bcrypt.hash(password, 10);

    await db.update(users).set(updateData).where(eq(users.id, req.user.id));
    res.json({ message: 'Đã cập nhật hồ sơ' });
  });

  // --- Obfuscate Routes ---
  app.post('/api/obfuscate', authenticateToken, async (req: any, res) => {
    const { fileName, fileType, content, options } = req.body;
    
    // Check balance
    const user = db.select().from(users).where(eq(users.id, req.user.id)).get();
    if (!user || user.balance < 1000) {
      return res.status(400).json({ message: 'Số dư không đủ, vui lòng nạp thêm.' });
    }

    // Real Obfuscation Logic
    let obfuscatedContent = '';
    if (fileType === 'javascript') {
      obfuscatedContent = obfuscateJS(content, options);
    } else if (fileType === 'python') {
      obfuscatedContent = obfuscatePython(content);
    } else if (fileType === 'html') {
      obfuscatedContent = obfuscateHTML(content);
    }

    // Deduct balance and Save history
    const historyId = uuidv4();
    await db.transaction(async (tx) => {
      await tx.update(users).set({ balance: user.balance - 1000 }).where(eq(users.id, req.user.id));
      await tx.insert(obfuscateHistory).values({
        id: historyId,
        userId: req.user.id,
        fileName,
        fileType,
        fileSize: content.length,
        fee: 1000,
        content: obfuscatedContent,
        originalContent: content,
        createdAt: new Date(),
      });
      await tx.insert(transactions).values({
        id: uuidv4(),
        userId: req.user.id,
        amount: 1000,
        type: 'obfuscate',
        description: `Bảo vệ tệp ${fileName}`,
        status: 'success',
        createdAt: new Date(),
      });
    });

    res.json({ success: true, historyId, obfuscatedContent });
  });

  app.get('/api/history/obf', authenticateToken, async (req: any, res) => {
    const history = db.select().from(obfuscateHistory).where(eq(obfuscateHistory.userId, req.user.id)).orderBy(desc(obfuscateHistory.createdAt)).all();
    res.json(history);
  });

  app.get('/api/history/transactions', authenticateToken, async (req: any, res) => {
    const userTransactions = db.select().from(transactions).where(eq(transactions.userId, req.user.id)).orderBy(desc(transactions.createdAt)).all();
    res.json(userTransactions);
  });

  // --- Payment Routes (VietQR) ---
  app.post('/api/payment/create', authenticateToken, async (req: any, res) => {
    const { amount } = req.body;
    if (amount < 5000) return res.status(400).json({ message: 'Nạp tối thiểu 5.000 VNĐ' });

    const transactionCode = `NAP_${Math.floor(10000 + Math.random() * 90000)}`;
    const bankId = 'MB'; // Example Bank: MBBank
    const accountNumber = '123456789'; // Your account number
    const accountName = 'GIABAO OBF OWNER';
    
    // VietQR Format: https://img.vietqr.io/image/<BANK_ID>-<ACCOUNT_NUMBER>-<TEMPLATE>.png?amount=<AMOUNT>&addInfo=<DESCRIPTION>&accountName=<NAME>
    const qrUrl = `https://img.vietqr.io/image/${bankId}-${accountNumber}-compact.png?amount=${amount}&addInfo=${transactionCode}&accountName=${encodeURIComponent(accountName)}`;

    const transaction = {
      id: uuidv4(),
      userId: req.user.id,
      amount,
      type: 'topup' as const,
      description: `Nạp tiền qua VietQR: ${transactionCode}`,
      status: 'pending' as const,
      transactionCode,
      qrContent: qrUrl,
      createdAt: new Date(),
    };

    await db.insert(transactions).values(transaction);
    res.json({ transaction });
  });

  // Simulator for payment success (since we don't have a real banking webhook)
  app.post('/api/payment/simulate-success', authenticateToken, async (req: any, res) => {
    const { transactionId } = req.body;
    const transaction = db.select().from(transactions).where(eq(transactions.id, transactionId)).get();
    if (transaction && transaction.status === 'pending') {
      await db.transaction(async (tx) => {
        await tx.update(transactions).set({ status: 'success' }).where(eq(transactions.id, transactionId));
        const user = tx.select().from(users).where(eq(users.id, transaction.userId)).get();
        if (user) {
          await tx.update(users).set({ balance: user.balance + transaction.amount }).where(eq(users.id, transaction.userId));
        }
      });
      res.json({ success: true });
    } else {
      res.status(400).json({ message: 'Giao dịch không hợp lệ' });
    }
  });

  // Vite and Static Files
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
