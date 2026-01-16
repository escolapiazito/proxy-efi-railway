require('dotenv').config();
const express = require('express');
const https = require('https');
const cors = require('cors');

const app = express();

// CORS configuration
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map(o => o.trim()).filter(Boolean);

app.use(cors({
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
  credentials: true
}));

app.use(express.json());

// Load certificate from base64
let pfxBuffer;
try {
  if (!process.env.EFI_CERTIFICATE_BASE64) {
    throw new Error('EFI_CERTIFICATE_BASE64 not configured');
  }
  pfxBuffer = Buffer.from(process.env.EFI_CERTIFICATE_BASE64, 'base64');
  console.log('Certificate loaded from base64');
} catch (error) {
  console.error('Error loading certificate:', error.message);
}

// API Key middleware
const requireApiKey = (req, res, next) => {
  const apiKey = req.headers['x-api-key'];
  if (!apiKey || apiKey !== process.env.PROXY_API_KEY) {
    return res.status(401).json({ error: 'Invalid API Key' });
  }
  next();
};

// Get EFI base URL
const getEfiBaseUrl = () => {
  return process.env.USE_SANDBOX === 'true' 
    ? 'https://pix-h.api.efipay.com.br'
    : 'https://pix.api.efipay.com.br';
};

// Make request to EFI with mTLS
const makeEfiRequest = (path, method, body, token) => {
  return new Promise((resolve, reject) => {
    const baseUrl = getEfiBaseUrl();
    const url = new URL(path, baseUrl);
    
    const options = {
      hostname: url.hostname,
      port: 443,
      path: url.pathname + url.search,
      method: method,
      pfx: pfxBuffer,
      passphrase: process.env.EFI_CERTIFICATE_PASSWORD || '',
      headers: {
        'Content-Type': 'application/json',
      }
    };

    if (token) {
      options.headers['Authorization'] = `Bearer ${token}`;
    }

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: JSON.parse(data) });
        } catch {
          resolve({ status: res.statusCode, data: data });
        }
      });
    });

    req.on('error', reject);
    
    if (body && method !== 'GET') {
      req.write(JSON.stringify(body));
    }
    
    req.end();
  });
};

// Health check (no auth required)
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    timestamp: new Date().toISOString(),
    certificate: pfxBuffer ? 'loaded' : 'not loaded',
    environment: process.env.USE_SANDBOX === 'true' ? 'sandbox' : 'production'
  });
});

// Auth endpoint - get access token
app.post('/auth', requireApiKey, async (req, res) => {
  try {
    const credentials = Buffer.from(
      `${process.env.EFI_CLIENT_ID}:${process.env.EFI_CLIENT_SECRET}`
    ).toString('base64');

    const baseUrl = getEfiBaseUrl();
    const url = new URL('/oauth/token', baseUrl);

    const options = {
      hostname: url.hostname,
      port: 443,
      path: url.pathname,
      method: 'POST',
      pfx: pfxBuffer,
      passphrase: process.env.EFI_CERTIFICATE_PASSWORD || '',
      headers: {
        'Authorization': `Basic ${credentials}`,
        'Content-Type': 'application/json',
      }
    };

    const authReq = https.request(options, (authRes) => {
      let data = '';
      authRes.on('data', chunk => data += chunk);
      authRes.on('end', () => {
        try {
          const result = JSON.parse(data);
          res.status(authRes.statusCode).json(result);
        } catch {
          res.status(500).json({ error: 'Failed to parse response', raw: data });
        }
      });
    });

    authReq.on('error', (error) => {
      res.status(500).json({ error: error.message });
    });

    authReq.write(JSON.stringify({ grant_type: 'client_credentials' }));
    authReq.end();

  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Test auth endpoint
app.get('/auth/test', requireApiKey, async (req, res) => {
  try {
    const credentials = Buffer.from(
      `${process.env.EFI_CLIENT_ID}:${process.env.EFI_CLIENT_SECRET}`
    ).toString('base64');

    const baseUrl = getEfiBaseUrl();
    const url = new URL('/oauth/token', baseUrl);

    const options = {
      hostname: url.hostname,
      port: 443,
      path: url.pathname,
      method: 'POST',
      pfx: pfxBuffer,
      passphrase: process.env.EFI_CERTIFICATE_PASSWORD || '',
      headers: {
        'Authorization': `Basic ${credentials}`,
        'Content-Type': 'application/json',
      }
    };

    const authReq = https.request(options, (authRes) => {
      let data = '';
      authRes.on('data', chunk => data += chunk);
      authRes.on('end', () => {
        try {
          const result = JSON.parse(data);
          res.json({
            success: authRes.statusCode === 200,
            status: authRes.statusCode,
            hasAccessToken: !!result.access_token,
            expiresIn: result.expires_in,
            environment: process.env.USE_SANDBOX === 'true' ? 'sandbox' : 'production'
          });
        } catch {
          res.status(500).json({ error: 'Failed to parse response' });
        }
      });
    });

    authReq.on('error', (error) => {
      res.status(500).json({ error: error.message });
    });

    authReq.write(JSON.stringify({ grant_type: 'client_credentials' }));
    authReq.end();

  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create immediate charge (cobrança)
app.post('/pix/cob', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const { txid, ...body } = req.body;
    const path = txid ? `/v2/cob/${txid}` : '/v2/cob';
    const method = txid ? 'PUT' : 'POST';

    const result = await makeEfiRequest(path, method, body, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get charge by txid
app.get('/pix/cob/:txid', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const result = await makeEfiRequest(`/v2/cob/${req.params.txid}`, 'GET', null, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get QR Code
app.get('/pix/loc/:locId/qrcode', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const result = await makeEfiRequest(`/v2/loc/${req.params.locId}/qrcode`, 'GET', null, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Send PIX
app.post('/pix/send', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const { idEnvio, ...body } = req.body;
    const result = await makeEfiRequest(`/v2/pix/${idEnvio}`, 'PUT', body, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// List received PIX
app.get('/pix/received', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const queryString = new URLSearchParams(req.query).toString();
    const path = `/v2/pix${queryString ? '?' + queryString : ''}`;
    
    const result = await makeEfiRequest(path, 'GET', null, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// List/Create EVP keys
app.get('/pix/evp', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const result = await makeEfiRequest('/v2/gn/evp', 'GET', null, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/pix/evp', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Bearer token required' });
    }

    const result = await makeEfiRequest('/v2/gn/evp', 'POST', {}, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Generic proxy for other endpoints
app.all('/api/*', requireApiKey, async (req, res) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    const path = req.path.replace('/api', '');
    
    const result = await makeEfiRequest(path, req.method, req.body, token);
    res.status(result.status).json(result.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`EFI Proxy running on port ${PORT}`);
  console.log(`Environment: ${process.env.USE_SANDBOX === 'true' ? 'SANDBOX' : 'PRODUCTION'}`);
  console.log(`Certificate: ${pfxBuffer ? 'Loaded' : 'NOT LOADED'}`);
});
