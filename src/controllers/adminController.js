const Admin = require('../models/Admin');
const User = require('../models/User');
const Seller = require('../models/Seller');
const Store = require('../models/Store');
const Order = require('../models/Order');
const Product = require('../models/Product');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const SALT_ROUNDS = 10;

exports.verifyToken = (req, res) => {
    res.json({ valid: true });
};

exports.register = async (req, res) => {
    try {
        const { email, password, fullname } = req.body;

        // Check if admin already exists
        const existingAdmin = await Admin.findOne({ email });
        if (existingAdmin) {
            return res.status(400).json({ error: 'Admin already registered with this email' });
        }

        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
        const admin = new Admin({
            email,
            password: hashedPassword,
            fullname
        });

        await admin.save();

        res.status(201).json({
            message: 'Admin registered successfully',
            admin: {
                id: admin._id,
                email: admin.email,
                fullname: admin.fullname
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.login = async (req, res) => {
    try {
        const { email, password } = req.body;
        const admin = await Admin.findOne({ email });

        if (!admin) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        const passwordMatch = await bcrypt.compare(password, admin.password);
        if (!passwordMatch) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        // Update last login
        admin.lastLogin = new Date();
        await admin.save();

        // Generate JWT token
        const token = jwt.sign(
            { adminId: admin._id, email: admin.email, role: admin.role },
            process.env.JWT_SECRET || 'your-secret-key',
            { expiresIn: '8h' }
        );

        res.status(200).json({
            message: 'Login successful',
            admin: {
                id: admin._id,
                email: admin.email,
                fullname: admin.fullname,
                role: admin.role
            },
            token: token
        });
    } catch (error) {
        res.status(500).json({ error: 'Server error during login' });
    }
};

exports.getStats = async (req, res) => {
    try {
        const totalUsers = await User.countDocuments();
        const totalSellers = await Seller.countDocuments();
        const totalStores = await Store.countDocuments();
        const totalOrders = await Order.countDocuments();
        const totalProducts = await Product.countDocuments();

        // Get recent orders
        const recentOrders = await Order.find()
            .sort({ orderDate: -1 })
            .limit(5)
            .populate('storeId', 'storeName');

        // Get recent stores
        const recentStores = await Store.find()
            .sort({ createdAt: -1 })
            .limit(5);

        res.json({
            stats: {
                totalUsers,
                totalSellers,
                totalStores,
                totalOrders,
                totalProducts
            },
            recentOrders,
            recentStores
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getUsers = async (req, res) => {
    try {
        const { page = 1, limit = 10, search } = req.query;
        const skip = (page - 1) * limit;

        let query = {};
        if (search) {
            query = {
                $or: [
                    { fullname: { $regex: search, $options: 'i' } },
                    { email: { $regex: search, $options: 'i' } }
                ]
            };
        }

        const users = await User.find(query, { password: 0 })
            .sort({ _id: -1 })
            .skip(skip)
            .limit(parseInt(limit));

        const total = await User.countDocuments(query);

        res.json({
            users,
            totalPages: Math.ceil(total / limit),
            currentPage: page,
            total
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getSellers = async (req, res) => {
    try {
        const { page = 1, limit = 10, search } = req.query;
        const skip = (page - 1) * limit;

        let query = {};
        if (search) {
            query = {
                $or: [
                    { fullname: { $regex: search, $options: 'i' } },
                    { email: { $regex: search, $options: 'i' } }
                ]
            };
        }

        const sellers = await Seller.find(query, { password: 0 })
            .sort({ _id: -1 })
            .skip(skip)
            .limit(parseInt(limit));

        // Count stores for each seller
        const sellersWithStoreCounts = await Promise.all(sellers.map(async (seller) => {
            const storeCount = await Store.countDocuments({ seller: seller._id.toString() });
            return {
                ...seller._doc,
                storeCount
            };
        }));

        const total = await Seller.countDocuments(query);

        res.json({
            sellers: sellersWithStoreCounts,
            totalPages: Math.ceil(total / limit),
            currentPage: page,
            total
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getStores = async (req, res) => {
    try {
        const { page = 1, limit = 10, search } = req.query;
        const skip = (page - 1) * limit;

        let query = {};
        if (search) {
            query = {
                $or: [
                    { storeName: { $regex: search, $options: 'i' } },
                    { description: { $regex: search, $options: 'i' } }
                ]
            };
        }

        const stores = await Store.find(query)
            .sort({ createdAt: -1 })
            .skip(skip)
            .limit(parseInt(limit));

        // Count products for each store
        const storesWithProductCounts = await Promise.all(stores.map(async (store) => {
            const productCount = await Product.countDocuments({ storeId: store._id });
            return {
                ...store._doc,
                productCount
            };
        }));

        const total = await Store.countDocuments(query);

        res.json({
            stores: storesWithProductCounts,
            totalPages: Math.ceil(total / limit),
            currentPage: page,
            total
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getProducts = async (req, res) => {
    try {
        const { page = 1, limit = 10, search } = req.query;
        const skip = (page - 1) * limit;

        let query = {};
        if (search) {
            query = {
                $or: [
                    { name: { $regex: search, $options: 'i' } },
                    { description: { $regex: search, $options: 'i' } }
                ]
            };
        }

        const products = await Product.find(query)
            .sort({ _id: -1 })
            .skip(skip)
            .limit(parseInt(limit))
            .populate('storeId', 'storeName');

        const total = await Product.countDocuments(query);

        res.json({
            products,
            totalPages: Math.ceil(total / limit),
            currentPage: page,
            total
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getOrders = async (req, res) => {
    try {
        const { page = 1, limit = 10, search, status } = req.query;
        const skip = (page - 1) * limit;

        let query = {};

        if (search) {
            query = {
                $or: [
                    { customerName: { $regex: search, $options: 'i' } },
                    { customerEmail: { $regex: search, $options: 'i' } }
                ]
            };
        }

        if (status) {
            query.status = status;
        }

        const orders = await Order.find(query)
            .sort({ orderDate: -1 })
            .skip(skip)
            .limit(parseInt(limit))
            .populate('storeId', 'storeName');

        const total = await Order.countDocuments(query);

        res.json({
            orders,
            totalPages: Math.ceil(total / limit),
            currentPage: page,
            total
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.updateStoreStatus = async (req, res) => {
    try {
        const { id } = req.params;
        const { status } = req.body;

        if (!['active', 'inactive', 'suspended'].includes(status)) {
            return res.status(400).json({ error: 'Invalid status' });
        }

        const store = await Store.findByIdAndUpdate(
            id,
            { status },
            { new: true }
        );

        if (!store) {
            return res.status(404).json({ error: 'Store not found' });
        }

        res.json(store);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.updateUser = async (req, res) => {
    try {
        const { id } = req.params;
        const { fullname, email } = req.body;

        // Make sure password isn't updated through this endpoint
        const updates = { fullname, email };

        const user = await User.findByIdAndUpdate(
            id,
            updates,
            { new: true, select: '-password' }
        );

        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json(user);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.deleteUser = async (req, res) => {
    try {
        const { id } = req.params;

        const user = await User.findByIdAndDelete(id);

        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({ message: 'User deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.updateSeller = async (req, res) => {
    try {
        const { id } = req.params;
        const { fullname, email } = req.body;

        // Make sure password isn't updated through this endpoint
        const updates = { fullname, email };

        const seller = await Seller.findByIdAndUpdate(
            id,
            updates,
            { new: true, select: '-password' }
        );

        if (!seller) {
            return res.status(404).json({ error: 'Seller not found' });
        }

        res.json(seller);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.deleteSeller = async (req, res) => {
    try {
        const { id } = req.params;

        // First check if seller has stores
        const storeCount = await Store.countDocuments({ seller: id });

        if (storeCount > 0) {
            return res.status(400).json({
                error: 'Cannot delete seller with existing stores. Delete stores first.'
            });
        }

        const seller = await Seller.findByIdAndDelete(id);

        if (!seller) {
            return res.status(404).json({ error: 'Seller not found' });
        }

        res.json({ message: 'Seller deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.updateSettings = async (req, res) => {
    try {
        const { id } = req.admin;
        const { fullname, email, currentPassword, newPassword } = req.body;

        const admin = await Admin.findById(id);

        if (!admin) {
            return res.status(404).json({ error: 'Admin not found' });
        }

        // If changing password
        if (currentPassword && newPassword) {
            const passwordMatch = await bcrypt.compare(currentPassword, admin.password);

            if (!passwordMatch) {
                return res.status(401).json({ error: 'Current password is incorrect' });
            }

            admin.password = await bcrypt.hash(newPassword, SALT_ROUNDS);
        }

        // Update other fields
        admin.fullname = fullname || admin.fullname;
        admin.email = email || admin.email;

        await admin.save();

        res.json({
            message: 'Settings updated successfully',
            admin: {
                id: admin._id,
                email: admin.email,
                fullname: admin.fullname
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.getSalesReport = async (req, res) => {
    try {
        const { startDate, endDate } = req.query;

        let query = {};

        if (startDate && endDate) {
            query.orderDate = {
                $gte: new Date(startDate),
                $lte: new Date(endDate)
            };
        }

        const orders = await Order.find(query)
            .sort({ orderDate: -1 })
            .populate('storeId', 'storeName');

        // Calculate total sales
        const totalSales = orders.reduce((sum, order) => sum + order.totalAmount, 0);

        // Group by store
        const salesByStore = {};
        orders.forEach(order => {
            const storeName = order.storeId ? order.storeId.storeName : 'Unknown Store';
            if (!salesByStore[storeName]) {
                salesByStore[storeName] = {
                    totalAmount: 0,
                    orderCount: 0
                };
            }
            salesByStore[storeName].totalAmount += order.totalAmount;
            salesByStore[storeName].orderCount += 1;
        });

        res.json({
            totalOrders: orders.length,
            totalSales,
            salesByStore,
            orders
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};
