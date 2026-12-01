const express = require("express");
const app = express();

app.get("/admin/users", (req, res) => {
  // ruleid: js-client-controlled-authorization
  if (req.query.role === "admin") {
    return res.json(listUsers());
  }
  res.sendStatus(403);
});

app.delete("/posts/:id", (req, res) => {
  const isAdmin = req.cookies.isAdmin;
  // ruleid: js-client-controlled-authorization
  if (!isAdmin) return res.sendStatus(403);
  res.sendStatus(204);
});

app.post("/config", (req, res) => {
  // ruleid: js-client-controlled-authorization
  const allowed = req.headers["x-user-role"] === "superuser";
  res.json({ allowed });
});

// --- safe ---------------------------------------------------------------------------------

app.get("/admin/report", (req, res) => {
  // ok: js-client-controlled-authorization
  if (req.user.role === "admin") return res.json({});
  res.sendStatus(403);
});

app.post("/users", (req, res) => {
  // ok: js-client-controlled-authorization
  const user = createUser({ name: req.body.name, role: req.body.role });
  res.json(user);
});

app.get("/search", (req, res) => {
  // ok: js-client-controlled-authorization
  if (req.query.sort === "admin") res.json([]);
});

app.post("/users/:id/role", async (req, res) => {
  const role = req.body.role;
  const user = await findUser(req.params.id);
  authorize(req.user, "update", user);
  // ok: js-client-controlled-authorization
  if (user.role === role) return res.sendStatus(409);
  // ok: js-client-controlled-authorization
  if (canPromote(user, role)) user.role = role;
  res.json(user);
});

function UsersTable() {
  const params = new URLSearchParams(window.location.search);
  const role = params.get("role");
  const groupCount = new Map();
  // ok: js-client-controlled-authorization
  if (role) applyFilter(role);
  // ok: js-client-controlled-authorization
  if (groupCount.get(group) > 1) return null;
}

function listUsers() {
  return [];
}
function createUser(u) {
  return u;
}

// GROUP BY from a query object that isn't the request (Directus get-ast-from-query.ts).
function getAstFromQuery(options) {
  let fields = ['*'];
  // ok: js-client-controlled-authorization
  if (options.query.group) {
    fields = options.query.group;
  }
  return fields;
}

// Strapi users-permissions: the role id from the URL picks which role to delete.
async function deleteRole(ctx) {
  const roleID = ctx.params.role;
  // ok: js-client-controlled-authorization
  if (!roleID) {
    await validateDeleteRoleBody(ctx.params);
  }
}

function grant(req, res) {
  const role = req.body.role;
  // ruleid: js-client-controlled-authorization
  if (role === 'admin') res.send(adminPanel());
  const isAdmin = req.query.isAdmin;
  // ruleid: js-client-controlled-authorization
  if (isAdmin) res.send(adminPanel());
}
