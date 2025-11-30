const mongoose = require('mongoose');

const OrderSchema = new mongoose.Schema({
    products: [{
        productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product' },
        name: String,
        price: Number,
        quantity: { type: Number, default: 1 }
    }],
    storeId: { type: mongoose.Schema.Types.ObjectId, ref: 'Store' },
    customerName: String,
    customerEmail: String,
    customerAddress: String,
    customerPhone: String,
    paymentMethod: String,
    orderDate: { type: Date, default: Date.now },
    status: { type: String, default: 'Pending' },
    totalAmount: Number
});

module.exports = mongoose.model('Order', OrderSchema);
