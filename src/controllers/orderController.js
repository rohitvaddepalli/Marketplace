const Order = require('../models/Order');
const Product = require('../models/Product');
const Store = require('../models/Store');
const transporter = require('../config/email');
const { ObjectId } = require('mongoose').Types;

// Function to send order confirmation email
async function sendOrderConfirmationEmail(order) {
    try {
        const mailOptions = {
            from: process.env.SMTP_FROM,
            to: order.customerEmail,
            subject: `Your Order Confirmation #${order._id}`,
            html: `
                    <h1>Thank you for your order!</h1>
                    <p>Hello ${order.customerName},</p>
                    <p>Your order has been received and is being processed.</p>

                    <h2>Order Details</h2>
                    <p><strong>Order ID:</strong> ${order._id}</p>
                    <p><strong>Order Date:</strong> ${new Date(order.orderDate).toLocaleString()}</p>
                    <p><strong>Total Amount:</strong> ₹${order.totalAmount.toFixed(2)}</p>
                    <p><strong>Payment Method:</strong> ${order.paymentMethod}</p>

                    <h3>Items Ordered</h3>
                    <ul>
                        ${order.products.map(item => `
                            <li>
                                ${item.name} -
                                ₹${item.price.toFixed(2)} x
                                ${item.quantity} =
                                ₹${(item.price * item.quantity).toFixed(2)}
                            </li>
                        `).join('')}
                    </ul>

                    <p>We'll notify you when your order ships.</p>
                    <p>Thank you for shopping with us!</p>
                `
        };

        await transporter.sendMail(mailOptions);
        console.log('Order confirmation email sent to:', order.customerEmail);
    } catch (error) {
        console.error('Error sending order confirmation email:', error);
    }
}

async function sendOtpEmail(email, otp, orderCode) {
    try {
        const mailOptions = {
            from: process.env.SMTP_FROM,
            to: email,
            subject: `Delivery OTP for Order #${orderCode}`,
            html: `
                <h2>Your OTP for Order Delivery</h2>
                <p>Your order is ready for delivery.</p>
                <p>Please provide the following OTP to the delivery person:</p>
                <h1 style="font-size: 32px; padding: 10px; background-color: #f0f0f0; text-align: center; letter-spacing: 5px;">${otp}</h1>
                <p>This OTP is valid for the next 30 minutes.</p>
                <p>Thank you for your order!</p>
            `
        };

        await transporter.sendMail(mailOptions);
        console.log('OTP email sent to:', email);
        return true;
    } catch (error) {
        console.error('Error sending OTP email:', error);
        return false;
    }
}

exports.createOrder = async (req, res) => {
    try {
        const { products, customerName, customerEmail, customerPhone, customerAddress, paymentMethod, totalAmount, storeId } = req.body;

        // Validate required fields
        const missingFields = [];
        if (!products || !products.length) missingFields.push('products');
        if (!customerName) missingFields.push('customerName');
        if (!customerEmail) missingFields.push('customerEmail');
        if (!customerAddress) missingFields.push('customerAddress');
        if (!customerPhone) missingFields.push('customerPhone');
        if (!paymentMethod) missingFields.push('paymentMethod');
        if (!totalAmount) missingFields.push('totalAmount');
        if (!storeId) missingFields.push('storeId');

        if (missingFields.length > 0) {
            return res.status(400).json({
                error: 'Missing required fields',
                missingFields
            });
        }

        // Validate email format
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customerEmail)) {
            return res.status(400).json({ error: 'Invalid email format' });
        }

        // Validate product IDs and quantities
        for (const product of products) {
            if (!ObjectId.isValid(product.productId)) {
                return res.status(400).json({ error: 'Invalid product ID format' });
            }
            if (product.quantity < 1) {
                return res.status(400).json({ error: 'Product quantity must be at least 1' });
            }
        }

        // Validate store ID
        if (!ObjectId.isValid(storeId)) {
            return res.status(400).json({ error: 'Invalid store ID format' });
        }

        // Check if store exists
        const storeExists = await Store.findById(storeId);
        if (!storeExists) {
            return res.status(404).json({ error: 'Store not found' });
        }

        // Check product availability
        for (const item of products) {
            const product = await Product.findById(item.productId);
            if (!product) {
                return res.status(404).json({
                    error: `Product not found: ${item.productName}`
                });
            }
            if (product.stock < item.quantity) {
                return res.status(400).json({
                    error: `Insufficient stock for ${item.productName}`
                });
            }
        }

        // Create the order
        const order = new Order({
            products: products.map(p => ({
                productId: p.productId,
                name: p.productName,
                price: p.price,
                quantity: p.quantity
            })),
            storeId,
            customerName: customerName.trim(),
            customerEmail: customerEmail.trim(),
            customerAddress: customerAddress.trim(),
            customerPhone: customerPhone.trim(),
            paymentMethod,
            totalAmount,
            status: 'Pending'
        });

        await order.save();

        // Update product stock levels
        for (const item of products) {
            await Product.findByIdAndUpdate(item.productId, {
                $inc: { stock: -item.quantity }
            });
        }
        sendOrderConfirmationEmail(order);

        res.status(201).json(order);
    } catch (error) {
        console.error('Error creating order:', error);
        res.status(500).json({
            error: 'Failed to create order',
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
};

exports.getOrders = async (req, res) => {
    try {
        const { storeId, email } = req.query;
        let query = {};

        if (storeId) {
            query.storeId = storeId;
        }

        if (email) {
            query.customerEmail = email;
        }

        const orders = await Order.find(query)
            .sort({ orderDate: -1 })
            .populate('products.productId', 'name image price');

        res.json(orders);
    } catch (error) {
        console.error('Error in /api/orders:', error);
        res.status(500).json({ error: error.message });
    }
};

exports.updateOrder = async (req, res) => {
    try {
        const order = await Order.findByIdAndUpdate(
            req.params.id,
            { status: req.body.status },
            { new: true }
        );
        res.json(order);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.deleteOrder = async (req, res) => {
    try {
        const { id } = req.params;
        await Order.findByIdAndDelete(id);
        res.json({ message: 'Order deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
};

exports.sendOtp = async (req, res) => {
    try {
        const { orderId, customerEmail, orderCode } = req.body;

        // Generate a random 6-digit OTP
        const otp = Math.floor(100000 + Math.random() * 900000).toString();

        // Send the OTP via email
        const emailSent = await sendOtpEmail(customerEmail, otp, orderCode);

        if (emailSent) {
            res.status(200).json({
                success: true,
                message: 'OTP sent successfully',
                otp: otp // In a production app, you would store this securely
            });
        } else {
            res.status(500).json({
                success: false,
                message: 'Failed to send OTP'
            });
        }
    } catch (error) {
        console.error('Error in send-otp endpoint:', error);
        res.status(500).json({
            success: false,
            message: 'Server error while sending OTP',
            error: error.message
        });
    }
};
