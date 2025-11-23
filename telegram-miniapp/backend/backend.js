// Minimal Express backend to forward messages to Telegram Bot API
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const axios = require('axios');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(bodyParser.json());

const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.CHAT_ID; // optional: default target chat

app.get('/health', (req, res) => res.json({ ok: true }));

app.post('/api/send', async (req, res) => {
  const { text, user, init_data, init_data_hash } = req.body || {};
  // Optional: verify Telegram initData if provided (requires BOT_TOKEN)
  if (init_data && init_data_hash) {
    if (!BOT_TOKEN) return res.status(500).json({ error: 'BOT_TOKEN required to verify init_data' });
    const ok = verifyInitData(init_data, init_data_hash, BOT_TOKEN);
    if (!ok) return res.status(401).json({ error: 'init_data verification failed' });
  }

  const { text: _text, user: _user } = req.body || {};
  const chatId = CHAT_ID || (user && user.id) || ( _user && _user.id );
  if (!BOT_TOKEN) return res.status(500).json({ error: 'BOT_TOKEN not configured' });
  if (!chatId) return res.status(400).json({ error: 'CHAT_ID not provided and user.id missing' });
  try {
    const resp = await axios.post(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      chat_id: chatId,
      text: text || `WebApp user data: ${JSON.stringify(user || {})}`,
      parse_mode: 'HTML'
    });
    res.json({ ok: true, result: resp.data });
  } catch (err) {
    console.error('send error', err?.response?.data || err.message || err);
    res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// Verify Telegram WebApp initData integrity.
// Algorithm (Telegram docs):
// 1. Build `data_check_string` by sorting params (key=value) joined by "\n".
// 2. Compute `secret_key` = SHA256(bot_token).
// 3. Compute HMAC_SHA256(secret_key, data_check_string) and compare hex to init_data_hash.
function verifyInitData(initDataString, initDataHash, botToken) {
  try {
    // Parse initDataQuery string like "key1=value1&key2=value2" into entries
    const params = new URLSearchParams(initDataString);
    const entries = [];
    for (const [k, v] of params.entries()) {
      if (k === 'hash' || k === 'initDataHash') continue;
      entries.push(`${k}=${v}`);
    }
    entries.sort();
    const data_check_string = entries.join('\n');

    const secret_key = crypto.createHash('sha256').update(botToken).digest();
    const hmac = crypto.createHmac('sha256', secret_key).update(data_check_string).digest('hex');
    return hmac === initDataHash || hmac === (initDataHash || '').toString();
  } catch (e) {
    console.error('verifyInitData error', e);
    return false;
  }
}

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`backend listening on ${port}`));
