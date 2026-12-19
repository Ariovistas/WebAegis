// Fictional database helper for the demo fixture.
const https = require("https");

const agent = new https.Agent({ rejectUnauthorized: false });

module.exports = {
  agent,
  async query(sql) {
    return [];
  },
};
