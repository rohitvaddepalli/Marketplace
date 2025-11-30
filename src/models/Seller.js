const mongoose = require('mongoose');

const SellerSchema = new mongoose.Schema({
    fullname: String,
    email: { type: String, unique: true },
    password: String,
    createdAt: { type: Date, default: Date.now }
});

module.exports = mongoose.model('Seller', SellerSchema);
