const mongoose = require('mongoose');

const StoreSchema = new mongoose.Schema({
    seller: String,
    storeName: { type: String, unique: true },
    storeAddress: String,
    taxId: String,
    gstNumber: String,
    description: String,
    logoImage: String,
    storeUrl: { type: String, unique: true },
    createdAt: { type: Date, default: Date.now },
    status: { type: String, default: 'active', enum: ['active', 'inactive', 'suspended'] }
});

module.exports = mongoose.model('Store', StoreSchema);
