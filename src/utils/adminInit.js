const bcrypt = require('bcrypt');
const Admin = require('../models/Admin');
const SALT_ROUNDS = 10;

// Initialize default admin account if none exists
async function initializeDefaultAdmin() {
    try {
        const adminCount = await Admin.countDocuments();

        if (adminCount === 0) {
            const defaultEmail = 'admin@example.com';
            const defaultPassword = 'admin123';
            const hashedPassword = await bcrypt.hash(defaultPassword, SALT_ROUNDS);

            const admin = new Admin({
                email: defaultEmail,
                password: hashedPassword,
                fullname: 'System Administrator',
                role: 'superadmin'
            });

            await admin.save();
            console.log('Default admin account created:');
            console.log(`Email: ${defaultEmail}`);
            console.log(`Password: ${defaultPassword}`);
        }
    } catch (error) {
        console.error('Error initializing default admin:', error);
    }
}

module.exports = initializeDefaultAdmin;
