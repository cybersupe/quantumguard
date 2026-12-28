const crypto = require("crypto");
const https = require("https");

exports.agree = () => crypto.createECDH("prime256v1");
exports.etag = (body) => crypto.createHash("md5").update(body).digest("hex");
exports.partner = (path) => https.get({ host: "partner.example", path, rejectUnauthorized: false });
