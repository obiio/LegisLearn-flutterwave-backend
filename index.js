require('dotenv').config();
const express = require('express');
const axios = require('axios');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 4242;

const FLUTTERWAVE_SECRET_KEY = process.env.FLUTTERWAVE_SECRET_KEY;
const FLUTTERWAVE_PUBLIC_KEY = process.env.FLUTTERWAVE_PUBLIC_KEY;
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!FLUTTERWAVE_SECRET_KEY || !FLUTTERWAVE_PUBLIC_KEY || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error('Missing required env vars. Copy .env.example -> .env and fill values.');
  process.exit(1);
}

const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

// Need raw body for webhook signature verification
app.use(cors());
app.use(express.json({ verify: (req, res, buf) => { req.rawBody = buf; } }));

// Health endpoint
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

app.post('/initialize', async (req, res) => {
  try {
    const { email, amount, user_id, callback_url } = req.body;
    if (!email || !amount || !user_id) return res.status(400).json({ error: 'email, amount and user_id required' });

    // Flutterwave expects amount in minor units (kobo for NGN)
    const amountKobo = Number(amount);

    const payload = {
      tx_ref: `lglearn_${user_id}_${Date.now()}`,
      amount: amountKobo,
      currency: 'NGN',
      customer: {
        email,
        name: email.split('@')[0]
      },
      meta: {
        user_id
      },
      redirect_url: callback_url || 'legislearn://payment-callback'
    };

    const response = await axios.post('https://api.flutterwave.com/v3/payments', payload, {
      headers: {
        Authorization: `Bearer ${FLUTTERWAVE_SECRET_KEY}`,
        'Content-Type': 'application/json'
      }
    });

    return res.json(response.data);
  } catch (err) {
    console.error('Initialize error', err?.response?.data || err.message || err);
    return res.status(500).json({ error: 'Initialization failed', detail: err?.response?.data || err.message });
  }
});

app.post('/verify', async (req, res) => {
  try {
    const { tx_ref } = req.body;
    if (!tx_ref) return res.status(400).json({ error: 'tx_ref required' });

    const response = await axios.get(`https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=${encodeURIComponent(tx_ref)}`, {
      headers: { Authorization: `Bearer ${FLUTTERWAVE_SECRET_KEY}` }
    });

    const data = response.data;
    if (data.status === 'success' && data.data) {
      const payment = data.data;
      const meta = payment.meta || {};
      const uid = meta.user_id;

      // Record payment in payments table
      try {
        await supabaseAdmin.from('payments').insert([{
          user_id: uid || null,
          reference: payment.tx_ref,
          amount: payment.amount,
          currency: payment.currency || 'NGN',
          status: payment.status,
          gateway_response: payment.processor_response || null,
          paid_at: payment.created_at || null,
          raw: payment,
          created_at: new Date().toISOString(),
        }]);
      } catch (e) {
        console.warn('Could not insert payment record:', e?.message || e);
      }

      if (payment.status === 'successful' && uid) {
        // Update profile to premium
        await supabaseAdmin
          .from('profiles')
          .update({ subscription_tier: 'premium', updated_at: new Date().toISOString() })
          .eq('id', uid);
      }

      return res.json({ success: payment.status === 'successful', data });
    }

    return res.json({ success: false, data });
  } catch (err) {
    console.error('Verify error', err?.response?.data || err.message || err);
    return res.status(500).json({ error: 'Verification failed', detail: err?.response?.data || err.message });
  }
});

// Flutterwave webhook - verify signature then handle events
app.post('/webhook', async (req, res) => {
  try {
    const signature = req.headers['verif-hash'];
    const hash = crypto.createHmac('sha256', FLUTTERWAVE_SECRET_KEY).update(JSON.stringify(req.body)).digest('hex');
    if (signature !== hash) {
      console.warn('Invalid webhook signature');
      return res.status(401).send('Invalid signature');
    }

    const event = req.body;
    if (event && event.status === 'successful' && event.data) {
      const payment = event.data;
      const meta = payment.meta || {};
      const user_id = meta.user_id;

      // Record payment
      try {
        await supabaseAdmin.from('payments').insert([{
          user_id: user_id || null,
          reference: payment.tx_ref,
          amount: payment.amount,
          currency: payment.currency || 'NGN',
          status: payment.status,
          gateway_response: payment.processor_response || null,
          paid_at: payment.created_at || null,
          raw: payment,
          created_at: new Date().toISOString(),
        }]);
      } catch (e) {
        console.warn('Could not insert webhook payment record:', e?.message || e);
      }

      if (user_id) {
        await supabaseAdmin
          .from('profiles')
          .update({ subscription_tier: 'premium', updated_at: new Date().toISOString() })
          .eq('id', user_id);
      }
    }

    res.json({ received: true });
  } catch (err) {
    console.error('Webhook error', err);
    res.status(500).send('Server error');
  }
});

app.listen(PORT, () => {
  console.log(`Payment server listening on ${PORT}`);
});
