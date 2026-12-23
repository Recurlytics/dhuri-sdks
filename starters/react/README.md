# React starter

Sign-in and an access check with [Dhuri One](https://one.dhuritech.com), in a browser app with no server.

1. In the console, open **Connect**, choose **React** and create the app. Its redirect and sign-out address is `http://localhost:5173/`, including the last `/`.
2. Copy `.env.example` to `.env.local` and paste your values.
3. Run it:

```bash
npm install
npm run dev
```

Open http://localhost:5173 and sign in.

Checking access in the browser only decides what to show. Your backend has to check again before it does anything.
