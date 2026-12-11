const express = require('express');
const orders = require('./db/orders');
const { archiveDir } = require('./db/orders');
const router = express.Router();

router.get('/orders', async (req, res) => {
  res.json(await orders.findOrders(req.query.customer, req.query.status));
});

router.get('/orders/:id', async (req, res) => {
  res.json(await orders.findOrder(req.params.id));
});

router.post('/orders/archive', async (req, res) => {
  await archiveDir(req.body.name);
  res.sendStatus(202);
});

router.get('/orders/safe', async (req, res) => {
  // A fixed value: the summarised sink is reached with no request data.
  res.json(await orders.findOrders('internal', 'open'));
});

module.exports = router;
