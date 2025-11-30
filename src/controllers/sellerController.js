const Seller = require('../models/Seller');

exports.register = async (req, res) => {
    try {
        const { email, password } = req.body;

        // Check if email already exists
        const existingSeller = await Seller.findOne({ email });
        if (existingSeller) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        const seller = new Seller({ email, password });
        await seller.save();

        res.status(201).json({
            message: 'Seller registered successfully',
            seller: {
                id: seller._id,
                email: seller.email
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.login = async (req, res) => {
    try {
        const { email, password } = req.body;
        const seller = await Seller.findOne({ email });

        if (!seller) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        if (seller.password !== password) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        res.status(200).json({
            message: 'Login successful',
            seller: {
                id: seller._id,
                email: seller.email
            }
        });
    } catch (error) {
        res.status(500).json({ error: 'Server error during login' });
    }
};
