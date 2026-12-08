import express from 'express';
import jwt from 'jsonwebtoken';
import User from '../models/User.js';
import { protect } from '../middleware/authMiddleware.js';

const router = express.Router();

// Helper to generate JWT Token
const generateToken = (id) => {
  if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is not configured');
  return jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: '1d' });
};

// @desc    Register a new user
// @route   POST /api/auth/register
// @access  Public
router.post('/register', async (req, res) => {
  const { fullName, email, password, phone, address, latitude, longitude, role, occupation, avatar, idType, idFile } = req.body;

  try {
    if (!fullName?.trim() || !email?.trim() || !password || !phone?.trim() || !address?.trim()) {
      return res.status(400).json({ message: 'Full name, email, password, phone, and address are required.' });
    }
    const normalizedEmail = email.trim().toLowerCase();
    if (!['client', 'worker'].includes(role)) {
      return res.status(400).json({ message: 'Role must be client or worker. Administrator accounts must be created by an administrator.' });
    }
    if (role === 'worker' && !occupation?.trim()) {
      return res.status(400).json({ message: 'Occupation is required for worker registration.' });
    }
    // Password validation: Strong password required
    const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#])[A-Za-z\d@$!%*?&#]{8,}$/;
    if (!strongPasswordRegex.test(password)) {
      return res.status(400).json({ 
        message: 'Password is too weak. It must be at least 8 characters long, and contain at least one uppercase letter, one lowercase letter, one number, and one special character (@$!%*?&#).' 
      });
    }

    const userExists = await User.findOne({ email: normalizedEmail });

    if (userExists) {
      return res.status(400).json({ message: 'User already exists with this email' });
    }

    const user = await User.create({
      fullName,
      email: normalizedEmail,
      password,
      phone,
      address,
      latitude: latitude ? Number(latitude) : null,
      longitude: longitude ? Number(longitude) : null,
      role,
      occupation: role === 'worker' ? occupation : '',
      avatar: avatar || undefined,
      idType: idType || 'Aadhaar',
      idFile: idFile || '',
      isOnline: true,
      skills: role === 'worker' ? [occupation] : [],
    });

    if (user) {
      res.status(201).json({
        _id: user._id,
        fullName: user.fullName,
        email: user.email,
        phone: user.phone,
        address: user.address,
        role: user.role,
        occupation: user.occupation,
        avatar: user.avatar,
        latitude: user.latitude,
        longitude: user.longitude,
        isOnline: user.isOnline,
        rating: user.rating,
        token: generateToken(user._id),
        permissions: user.role === 'admin' 
          ? (user.permissions && user.permissions.length > 0 
              ? user.permissions 
              : (user.email === 'admin@quicklabour.com' 
                  ? ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts', 'admins']
                  : ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts']))
          : [],
      });
    } else {
      res.status(400).json({ message: 'Invalid user data' });
    }
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    return res.status(500).json({ message: 'The request could not be completed.' });
  }
});

// @desc    Authenticate user & get token
// @route   POST /api/auth/login
// @access  Public
router.post('/login', async (req, res) => {
  const { email, password } = req.body;

  try {
    if (!email?.trim() || !password) {
      return res.status(400).json({ message: 'Email/phone and password are required.' });
    }
    const loginValue = email.trim();
    const user = await User.findOne({
      $or: [
        { email: loginValue.toLowerCase() },
        { phone: loginValue }
      ]
    });

    if (user && (await user.matchPassword(password))) {
      res.json({
        _id: user._id,
        fullName: user.fullName,
        email: user.email,
        phone: user.phone,
        address: user.address,
        role: user.role,
        occupation: user.occupation,
        avatar: user.avatar,
        latitude: user.latitude,
        longitude: user.longitude,
        isOnline: user.isOnline,
        rating: user.rating,
        token: generateToken(user._id),
        permissions: user.role === 'admin' 
          ? (user.permissions && user.permissions.length > 0 
              ? user.permissions 
              : (user.email === 'admin@quicklabour.com' 
                  ? ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts', 'admins']
                  : ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts']))
          : [],
      });
    } else {
      return res.status(401).json({ message: 'Invalid email/phone or password.' });
    }
  } catch (error) {
    if (error.message === 'JWT_SECRET is not configured') {
      return res.status(500).json({ message: 'Authentication is not configured on the server.' });
    }
    return res.status(500).json({ message: 'Unable to log in right now.' });
  }
});

// @desc    Get user profile
// @route   GET /api/auth/profile
// @access  Private
router.get('/profile', protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);

    if (user) {
      res.json({
        _id: user._id,
        fullName: user.fullName,
        email: user.email,
        phone: user.phone,
        address: user.address,
        role: user.role,
        occupation: user.occupation,
        avatar: user.avatar,
        latitude: user.latitude,
        longitude: user.longitude,
        isOnline: user.isOnline,
        rating: user.rating,
        jobsCompleted: user.jobsCompleted,
        skills: user.skills,
        permissions: user.role === 'admin' 
          ? (user.permissions && user.permissions.length > 0 
              ? user.permissions 
              : (user.email === 'admin@quicklabour.com' 
                  ? ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts', 'admins']
                  : ['overview', 'clients', 'workers', 'jobs', 'reviews', 'contacts']))
          : [],
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    return res.status(500).json({ message: 'The request could not be completed.' });
  }
});

// @desc    Update user profile
// @route   PUT /api/auth/profile
// @access  Private
router.put('/profile', protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);

    if (user) {
      user.fullName = req.body.fullName || user.fullName;
      user.phone = req.body.phone || user.phone;
      user.address = req.body.address || user.address;
      user.avatar = req.body.avatar || user.avatar;
      
      if (user.role === 'worker' && req.body.occupation) {
        user.occupation = req.body.occupation;
        user.skills = [req.body.occupation];
      }

      const updatedUser = await user.save();

      res.json({
        _id: updatedUser._id,
        fullName: updatedUser.fullName,
        email: updatedUser.email,
        phone: updatedUser.phone,
        address: updatedUser.address,
        role: updatedUser.role,
        occupation: updatedUser.occupation,
        avatar: updatedUser.avatar,
        latitude: updatedUser.latitude,
        longitude: updatedUser.longitude,
        isOnline: updatedUser.isOnline,
        rating: updatedUser.rating,
        jobsCompleted: updatedUser.jobsCompleted,
        skills: updatedUser.skills
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    return res.status(500).json({ message: 'The request could not be completed.' });
  }
});

// @desc    Toggle Worker Online Status
// @route   PUT /api/auth/status
// @access  Private
router.put('/status', protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);

    if (user && user.role === 'worker') {
      user.isOnline = req.body.isOnline !== undefined ? req.body.isOnline : !user.isOnline;
      const updatedUser = await user.save();
      res.json({
        _id: updatedUser._id,
        isOnline: updatedUser.isOnline,
      });
    } else {
      res.status(404).json({ message: 'Worker profile not found' });
    }
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    return res.status(500).json({ message: 'The request could not be completed.' });
  }
});

// @desc    Get all active workers / filter by occupation
// @route   GET /api/auth/workers
// @access  Public
router.get('/workers', async (req, res) => {
  const { occupation } = req.query;
  try {
    let query = { role: 'worker' };
    if (occupation) {
      query.occupation = new RegExp(occupation, 'i');
    }
    const workers = await User.find(query).select('-password -plainPassword');
    res.json(workers);
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'An account with this email already exists.' });
    return res.status(500).json({ message: 'The request could not be completed.' });
  }
});

export default router;
