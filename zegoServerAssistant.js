"use strict";

const crypto = require("crypto");

function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function makeRandomIv() {
  const chars = "0123456789abcdefghijklmnopqrstuvwxyz";
  let iv = "";
  for (let i = 0; i < 16; i++) {
    iv += chars[Math.floor(Math.random() * chars.length)];
  }
  return iv;
}

function getAlgorithm(key) {
  const len = Buffer.from(key).length;
  if (len === 16) return "aes-128-cbc";
  if (len === 24) return "aes-192-cbc";
  if (len === 32) return "aes-256-cbc";
  throw new Error("Invalid server secret length");
}

function aesEncrypt(text, key, iv) {
  const cipher = crypto.createCipheriv(getAlgorithm(key), key, iv);
  cipher.setAutoPadding(true);
  return Buffer.concat([cipher.update(text), cipher.final()]);
}

function generateToken04(appId, userId, secret, expireSeconds, payload = "") {
  const ctime = Math.floor(Date.now() / 1000);
  const tokenInfo = {
    app_id: appId,
    user_id: userId,
    nonce: randomInt(-2147483648, 2147483647),
    ctime,
    expire: ctime + expireSeconds,
    payload,
  };

  const iv = makeRandomIv();
  const encrypted = aesEncrypt(JSON.stringify(tokenInfo), secret, iv);

  const buf = Buffer.concat([
    Buffer.alloc(8),
    Buffer.alloc(2),
    Buffer.from(iv),
    Buffer.alloc(2),
    encrypted,
  ]);

  buf.writeBigInt64BE(BigInt(tokenInfo.expire), 0);
  buf.writeUInt16BE(iv.length, 8);
  buf.writeUInt16BE(encrypted.length, 10 + iv.length);

  return "04" + buf.toString("base64");
}

module.exports = { generateToken04 };
