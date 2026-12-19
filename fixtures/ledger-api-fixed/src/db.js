// Fictional database helper for the demo fixture.
module.exports = {
  async query(sql, params) {
    return [];
  },
  async statementFor(user, name) {
    return Buffer.alloc(0);
  },
};
