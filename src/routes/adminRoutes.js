const express = require('express');
const router = express.Router();
const adminController = require('../controllers/adminController');
const adminAuth = require('../middleware/adminAuth');

router.post('/login', adminController.login);
router.post('/register', adminController.register); // Should be protected in production
router.get('/verify-token', adminAuth, adminController.verifyToken);

// Dashboard stats
router.get('/stats', adminAuth, adminController.getStats);

// User management
router.get('/users', adminAuth, adminController.getUsers);
router.put('/users/:id', adminAuth, adminController.updateUser);
router.delete('/users/:id', adminAuth, adminController.deleteUser);

// Seller management
router.get('/sellers', adminAuth, adminController.getSellers);
router.put('/sellers/:id', adminAuth, adminController.updateSeller);
router.delete('/sellers/:id', adminAuth, adminController.deleteSeller);

// Store management
router.get('/stores', adminAuth, adminController.getStores);
router.put('/stores/:id/status', adminAuth, adminController.updateStoreStatus);

// Product management
router.get('/products', adminAuth, adminController.getProducts);

// Order management
router.get('/orders', adminAuth, adminController.getOrders);

// Reports
router.get('/reports/sales', adminAuth, adminController.getSalesReport);

// Settings
router.put('/settings', adminAuth, adminController.updateSettings);

module.exports = router;
