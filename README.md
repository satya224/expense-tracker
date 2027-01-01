# SpendLens — Daily Expense Tracker (PWA)

A mobile-first, zero-backend Progressive Web App (PWA) deployed on GitHub Pages that tracks daily & monthly expenses across Credit Card, Bank Transfer, and UPI.

## Privacy & Encryption
Because GitHub Pages serves from a public repository on free plans, all transaction data in `data/transactions.enc.json` is encrypted with **AES-256-GCM** using a key derived via **PBKDF2-SHA256 (100,000 iterations)**. Decryption happens strictly in your browser using the Web Crypto API.

## Install on Phone
Open the GitHub Pages URL in Chrome (Android) or Safari (iOS) and tap **Add to Home Screen**.
