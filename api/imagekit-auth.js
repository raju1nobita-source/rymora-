const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({ error: "Authentication required" });
    }

    const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;

    if (!privateKey) {
      return res.status(500).json({ error: "Server configuration missing" });
    }

    const firebaseApiKey = "AIzaSyBhJSni0r9SEyDaPmLKF_MZmlMMvBkm56w";

    const verification = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${firebaseApiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken })
      }
    );

    if (!verification.ok) {
      return res.status(401).json({ error: "Invalid login session" });
    }

    const userData = await verification.json();

    if (!userData.users || !userData.users.length) {
      return res.status(401).json({ error: "User not found" });
    }

    const token = crypto.randomBytes(16).toString("hex");
    const expire = Math.floor(Date.now() / 1000) + 2400;

    const signature = crypto
      .createHmac("sha1", privateKey)
      .update(token + expire)
      .digest("hex");

    return res.status(200).json({
      token,
      expire,
      signature
    });

  } catch (error) {
    return res.status(500).json({ error: "Authentication failed" });
  }
};
