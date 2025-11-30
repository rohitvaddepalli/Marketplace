const Store = require('../models/Store');

exports.createStore = async (req, res) => {
    try {
        const { seller, storeName, storeAddress, taxId, gstNumber, description, logoImage } = req.body;

        // Basic validation
        if (!seller || !storeName || !storeAddress || !taxId || !gstNumber) {
            return res.status(400).json({ error: 'All required fields must be provided' });
        }

        // Additional validation for tax ID and GST number
        if (!/^\d{10}$/.test(taxId)) {
            return res.status(400).json({ error: 'Tax ID must be 10 digits' });
        }

        if (!/^\d{15}$/.test(gstNumber)) {
            return res.status(400).json({ error: 'GST Number must be 15 digits' });
        }

        // Check for existing store with same name
        const existingStore = await Store.findOne({
            $or: [
                { storeName },
                { storeUrl: storeName.toLowerCase().replace(/\s+/g, '-') }
            ]
        });

        if (existingStore) {
            return res.status(400).json({ error: 'Store name already exists. Please choose a different name.' });
        }

        const store = new Store({
            seller,
            storeName,
            storeAddress,
            taxId,
            gstNumber,
            description,
            logoImage,
            storeUrl: storeName.toLowerCase().replace(/\s+/g, '-')
        });

        await store.save();

        res.status(201).json({
            message: 'Store created successfully',
            store: {
                id: store._id,
                seller: store.seller,
                storeName: store.storeName,
                storeAddress: store.storeAddress,
                description: store.description,
                logoImage: store.logoImage
            }
        });
    } catch (error) {
        if (error.code === 11000) {
            return res.status(400).json({ error: 'Store name already exists. Please choose a different name.' });
        }
        res.status(500).json({ error: error.message });
    }
};

exports.getLatestStore = async (req, res) => {
    try {
        const store = await Store.findOne().sort({ createdAt: -1 });
        if (!store) {
            return res.status(404).json({ error: 'No stores found' });
        }
        res.json({
            id: store._id,
            seller: store.seller,
            storeName: store.storeName,
            storeAddress: store.storeAddress,
            description: store.description,
            logoImage: store.logoImage
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getStoreById = async (req, res) => {
    try {
        const store = await Store.findById(req.params.id);
        if (!store) {
            return res.status(404).json({ error: 'Store not found' });
        }
        res.json(store);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.updateStore = async (req, res) => {
    try {
        const { id } = req.params;
        const updates = req.body;

        const store = await Store.findByIdAndUpdate(id, updates, { new: true });
        if (!store) {
            return res.status(404).json({ error: 'Store not found' });
        }

        res.json({
            id: store._id,
            storeName: store.storeName,
            description: store.description,
            logoImage: store.logoImage
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.deleteStore = async (req, res) => {
    try {
        const { id } = req.params;
        const store = await Store.findByIdAndDelete(id);
        if (!store) {
            return res.status(404).json({ error: 'Store not found' });
        }
        res.json({ message: 'Store deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getStores = async (req, res) => {
    try {
        const { sellerId } = req.query;
        let query = {};

        if (sellerId) {
            query.seller = sellerId;
        }

        const stores = await Store.find(query, {
            storeName: 1,
            description: 1,
            logoImage: 1,
            createdAt: 1
        }).sort({ createdAt: -1 });

        res.json(stores);
    } catch (error) {
        console.error('Error fetching stores:', error);
        res.status(500).json({
            error: 'Failed to fetch stores',
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
};

exports.checkStoreName = async (req, res) => {
    try {
        const { name } = req.query;
        if (!name) {
            return res.status(400).json({ error: 'Name parameter is required' });
        }

        const existingStore = await Store.findOne({
            $or: [
                { storeName: name },
                { storeUrl: name.toLowerCase().replace(/\s+/g, '-') }
            ]
        });

        res.json({ exists: !!existingStore });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};
