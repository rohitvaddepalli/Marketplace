const mongoose = require('mongoose');

const ProductSchema = new mongoose.Schema({
    name: String,
    description: String,
    price: Number,
    stock: Number,
    image: String,
    storeId: { type: mongoose.Schema.Types.ObjectId, ref: 'Store' }
});

module.exports = mongoose.model('Product', ProductSchema);
