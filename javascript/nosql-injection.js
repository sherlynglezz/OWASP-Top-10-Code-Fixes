"use strict";

// Sample 6. authenticate supplies a trusted administrator identity.
// db is a connected MongoDB Db instance.
function registerUserLookup(app, db, authenticate) {
  app.get("/user", authenticate, async (req, res, next) => {
    try {
      res.set("Cache-Control", "no-store");
      if (!req.user) return res.sendStatus(401);
      if (req.user.role !== "admin") return res.sendStatus(403);

      const { username } = req.query;
      if (typeof username !== "string" || !/^[A-Za-z0-9_]{1,32}$/.test(username)) {
        return res.status(400).json({ error: "Provide one valid username." });
      }

      const user = await db.collection("users").findOne(
        { username: { $eq: username } },
        { projection: { _id: 0, username: 1, displayName: 1 } }
      );
      if (!user) return res.sendStatus(404);
      return res.json(user);
    } catch (error) {
      return next(error);
    }
  });
}

module.exports = { registerUserLookup };
