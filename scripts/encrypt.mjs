#!/usr/bin/env node
/**
 * Encrypt / decrypt / merge SpendLens transaction data using AES-256-GCM + PBKDF2-SHA256
 * Compatible with Web Crypto API in app.js.
 *
 * Usage:
 *   node scripts/encrypt.mjs encrypt <plain.json> <out.enc.json> <passcode-file>
 *   node scripts/encrypt.mjs decrypt <in.enc.json> <out.plain.json> <passcode-file>
 *   node scripts/encrypt.mjs merge <existing.enc.json> <new-txs.json> <passcode-file>
 */

import fs from 'node:fs';
import crypto from 'node:crypto';

const ITERATIONS = 100000;

function readPasscode(file) {
  return fs.readFileSync(file, 'utf8').trim();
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

const [, , cmd, arg1, arg2, arg3] = process.argv;

if (cmd === 'encrypt') {
  const plain = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const passcode = readPasscode(arg3);
  const enc = encryptJson(plain, passcode);
  fs.writeFileSync(arg2, JSON.stringify(enc, null, 2) + '\n');
  console.log(`Encrypted ${plain.transactions?.length || 0} transactions -> ${arg2}`);
} else if (cmd === 'decrypt') {
  const enc = JSON.parse(fs.readFileSync(arg1, 'utf8'));
  const passcode = readPasscode(arg3);
  const plain = decryptJson(enc, passcode);
  fs.writeFileSync(arg2, JSON.stringify(plain, null, 2) + '\n');
  console.log(`Decrypted ${plain.transactions?.length || 0} transactions -> ${arg2}`);
} else if (cmd === 'merge') {
  const passcode = readPasscode(arg3);
  let data = { currency: 'INR', startDate: '2027-01-01', lastUpdated: new Date().toISOString(), transactions: [] };
  if (fs.existsSync(arg1)) {
    const enc = JSON.parse(fs.readFileSync(arg1, 'utf8'));
    data = decryptJson(enc, passcode);
  }
  const incoming = JSON.parse(fs.readFileSync(arg2, 'utf8'));
  const list = Array.isArray(incoming) ? incoming : (incoming.transactions || []);
  let added = 0;
  for (const tx of list) {
    if (!data.transactions.some((e) => isDuplicate(e, tx))) {
      data.transactions.push(tx);
      added++;
    }
  }
  data.transactions.sort((a, b) =>
    `${b.date}T${b.time || '00:00'}`.localeCompare(`${a.date}T${a.time || '00:00'}`)
  );
  data.lastUpdated = new Date().toISOString();
  const encOut = encryptJson(data, passcode);
  fs.writeFileSync(arg1, JSON.stringify(encOut, null, 2) + '\n');
  console.log(`Merged: +${added} new, total ${data.transactions.length} -> ${arg1}`);
} else {
  console.error('Usage: encrypt | decrypt | merge');
  process.exit(1);
}
