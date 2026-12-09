"use strict";

// Sample 1. authenticate must verify the server session and load req.user
// from a trusted account store. User is the application's Mongoose model.
function registerProfileRoute(app, User, authenticate) {
  app.get("/profile/:userId", authenticate, async (req, res, next) => {
    try {
      res.set("Cache-Control", "no-store");
      if (!req.user) return res.sendStatus(401);

      const { userId } = req.params;
      if (!/^[0-9a-f]{24}$/i.test(userId)) return res.sendStatus(404);
      const targetId = userId.toLowerCase();
      const ownsProfile = String(req.user.id).toLowerCase() === targetId;
      if (!ownsProfile && req.user.role !== "admin") return res.sendStatus(403);

      const user = await User.findById(targetId, { username: 1, displayName: 1 }).lean();
      if (!user) return res.sendStatus(404);
      return res.json({
        id: String(user._id),
        username: user.username,
        displayName: user.displayName
      });
    } catch (error) {
      return next(error);
    }
  });
}

module.exports = { registerProfileRoute };
