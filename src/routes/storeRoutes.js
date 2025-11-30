const express = require('express');
const router = express.Router();
const storeController = require('../controllers/storeController');
const upload = require('../middleware/upload');

// Public routes
router.get('/latest', storeController.getLatestStore);
router.get('/check-name', storeController.checkStoreName);
router.get('/:id', storeController.getStoreById);
router.get('/', storeController.getStores);

// Protected routes (add auth middleware as needed)
router.post('/', storeController.createStore);
router.put('/:id', storeController.updateStore);
router.delete('/:id', storeController.deleteStore);

module.exports = router;
