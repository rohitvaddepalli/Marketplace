const mongoose = require('mongoose');

const AdminSchema = new mongoose.Schema({
    email: { type: String, unique: true },
    password: String,
    fullname: String,
    role: { type: String, default: 'admin' },
    lastLogin: Date
});

module.exports = mongoose.model('Admin', AdminSchema);
