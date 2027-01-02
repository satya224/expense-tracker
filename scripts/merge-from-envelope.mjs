#!/usr/bin/env node
/**
 * Hybrid RSA-OAEP-256 + AES-256-GCM envelope sealing & merging for SpendLens.
 *
 * Allows a Cloud (Remote) Agent with ONLY the public key to seal new transaction
 * JSON arrays so plaintext financial data never appears in GitHub Actions inputs
 * or logs. GitHub Actions unseals using INGEST_PRIVATE_KEY and merges into
 * data/transactions.enc.json using SPENDLENS_PASSCODE (both stored in GitHub Secrets).
 *
 * Usage:
 *   node scripts/merge-from-envelope.mjs seal <plain.json> <pub.pem> [out.envelope]
 *   node scripts/merge-from-envelope.mjs merge-sealed <existing.enc.json> <envelope|@file|env:VAR> <priv.pem|env:VAR> <passcode-file|env:VAR> [--dry-run]
 */

import fs from 'node:fs';
import crypto from 'node:crypto';

const ITERATIONS = 100000;

function readSecretArg(arg) {
  if (arg.startsWith('env:')) {
    const name = arg.slice(4);
    const val = process.env[name];
    if (!val || !val.trim()) {
      throw new Error(`Missing required environment variable: ${name}`);
    }
    return val.trim();
  }
  return fs.readFileSync(arg, 'utf8').trim();
}

function readEnvelopeArg(arg) {
  if (arg.startsWith('env:')) {
    const name = arg.slice(4);
    const val = process.env[name];
    if (!val || !val.trim()) {
      throw new Error(`Missing required environment variable: ${name}`);
    }
    return val.trim();
  }
  if (arg.startsWith('@')) {
    return fs.readFileSync(arg.slice(1), 'utf8').trim();
  }
  if (fs.existsSync(arg)) {
    return fs.readFileSync(arg, 'utf8').trim();
  }
  return arg.trim();
}

function deriveKey(passcode, salt) {
  return crypto.pbkdf2Sync(passcode, salt, ITERATIONS, 32, 'sha256');
}

function encryptJson(obj, passcode) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(passcode, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = Buffer.from(JSON.stringify(obj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    version: 1,
    algorithm: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: ITERATIONS,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

function decryptJson(encObj, passcode) {
  const salt = Buffer.from(encObj.salt, 'base64');
  const iv = Buffer.from(encObj.iv, 'base64');
  const tag = Buffer.from(encObj.tag, 'base64');
  const ciphertext = Buffer.from(encObj.ciphertext, 'base64');
  const key = crypto.pbkdf2Sync(passcode, salt, encObj.iterations || ITERATIONS, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

function sealPayload(plainJsonStr, publicKeyPem) {
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plainJsonStr, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ek = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    dek
  );
  const envelopeObj = {
    v: 1,
    alg: 'RSA-OAEP-256+A256GCM',
    ek: ek.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ct.toString('base64'),
  };
  return Buffer.from(JSON.stringify(envelopeObj), 'utf8').toString('base64url');
}

function unsealPayload(envelopeB64Url, privateKeyPem) {
  const envObj = JSON.parse(Buffer.from(envelopeB64Url, 'base64url').toString('utf8'));
  if (envObj.v !== 1 || envObj.alg !== 'RSA-OAEP-256+A256GCM') {
    throw new Error('Unsupported envelope format or algorithm.');
  }
  const dek = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    Buffer.from(envObj.ek, 'base64')
  );
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    dek,
    Buffer.from(envObj.iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(envObj.tag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(envObj.ct, 'base64')),
    decipher.final(),
  ]);
  return JSON.parse(plain.toString('utf8'));
}

function toMinutes(date, time) {
  const t = time || '00:00';
  return new Date(`${date}T${t}:00+05:30`).getTime() / 60000;
}

function isDuplicate(existing, candidate) {
  // 1. Exact same email / unique key
  if (candidate.emailId && existing.emailId === candidate.emailId) return true;
  const exType = existing.type || 'debit';
  const candType = candidate.type || 'debit';
  if (exType !== candType) return false;
  // 2. If both have a bank running balance (balanceAfter), they are the same tx ONLY if balanceAfter matches
  if (existing.balanceAfter != null && candidate.balanceAfter != null) {
    return (
      existing.date === candidate.date &&
      existing.amount === candidate.amount &&
      existing.account === candidate.account &&
      Math.abs(existing.balanceAfter - candidate.balanceAfter) < 0.01
    );
  }
  // 3. Cross-source dedup ONLY between a CC Bill Payment confirmation (e.g. CRED) and a bank debit alert
  if (Boolean(existing.isBillPayment) !== Boolean(candidate.isBillPayment)) {
    return (
      candidate.amount === existing.amount &&
      candidate.date === existing.date &&
      Math.abs(toMinutes(existing.date, existing.time) - toMinutes(candidate.date, candidate.time)) <= 10
    );
  }
  return false;
}

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const positional = args.filter((a) => a !== '--dry-run');
const [cmd, arg1, arg2, arg3, arg4] = positional;

if (cmd === 'seal') {
  if (!arg1 || !arg2) {
    console.error('Usage: seal <plain.json> <pub.pem> [out.envelope]');
    process.exit(1);
  }
  const plainJsonStr = fs.readFileSync(arg1, 'utf8');
  // Validate JSON before sealing
  JSON.parse(plainJsonStr);
  const pubPem = fs.readFileSync(arg2, 'utf8');
  const sealed = sealPayload(plainJsonStr, pubPem);
  if (arg3) {
    fs.writeFileSync(arg3, sealed + '\n');
    console.log(`Sealed envelope written -> ${arg3} (${sealed.length} chars)`);
  } else {
    process.stdout.write(sealed + '\n');
  }
} else if (cmd === 'merge-sealed') {
  if (!arg1 || !arg2 || !arg3 || !arg4) {
    console.error('Usage: merge-sealed <existing.enc.json> <envelope|@file|env:VAR> <priv.pem|env:VAR> <passcode-file|env:VAR> [--dry-run]');
    process.exit(1);
  }
  const envelopeStr = readEnvelopeArg(arg2);
  const privPem = readSecretArg(arg3);
  const passcode = readSecretArg(arg4);

  const incoming = unsealPayload(envelopeStr, privPem);
  const list = Array.isArray(incoming) ? incoming : (incoming.transactions || []);

  let data = { currency: 'INR', startDate: '2027-01-01', lastUpdated: new Date().toISOString(), transactions: [] };
  if (fs.existsSync(arg1)) {
    const enc = JSON.parse(fs.readFileSync(arg1, 'utf8'));
    data = decryptJson(enc, passcode);
  }

  let added = 0;
  for (const tx of list) {
    if (!data.transactions.some((e) => isDuplicate(e, tx))) {
      data.transactions.push(tx);
      added++;
    }
  }

  if (added === 0 || dryRun) {
    console.log(`Merged${dryRun ? ' (dry-run)' : ''}: +${added} new, total ${data.transactions.length}`);
    process.exit(0);
  }

  data.transactions.sort((a, b) =>
    `${b.date}T${b.time || '00:00'}`.localeCompare(`${a.date}T${a.time || '00:00'}`)
  );
  data.lastUpdated = new Date().toISOString();
  const encOut = encryptJson(data, passcode);
  fs.writeFileSync(arg1, JSON.stringify(encOut, null, 2) + '\n');
  console.log(`Merged: +${added} new, total ${data.transactions.length}`);
} else {
  console.error('Usage: seal | merge-sealed');
  process.exit(1);
}
