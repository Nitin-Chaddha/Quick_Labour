import express from 'express';
import Message from '../models/Message.js';
import User from '../models/User.js';
import { protect } from '../middleware/authMiddleware.js';

const router = express.Router();
const idOf = (value) => String(value ?? '');

// The authenticated account, not request-body IDs, determines the sender.
router.get('/conversation', protect, async (req, res) => {
  try {
    const otherUserId = req.query.userId1 === idOf(req.user._id)
      ? req.query.userId2
      : req.query.userId2 === idOf(req.user._id)
        ? req.query.userId1
        : null;

    if (!otherUserId) {
      return res.status(400).json({ message: 'Provide the current user ID and the other participant ID.' });
    }

    const currentId = idOf(req.user._id);
    const messages = await Message.find({
      $or: [
        { senderId: currentId, receiverId: idOf(otherUserId) },
        { senderId: idOf(otherUserId), receiverId: currentId },
      ],
    }).sort({ createdAt: 1 });

    return res.json(messages);
  } catch (error) {
    return res.status(500).json({ message: 'Unable to load conversation.' });
  }
});

router.get('/contacts/:userId', protect, async (req, res) => {
  try {
    const userId = idOf(req.user._id);
    if (idOf(req.params.userId) !== userId) {
      return res.status(403).json({ message: 'You can only view your own contacts.' });
    }

    const messages = await Message.find({
      $or: [{ senderId: userId }, { receiverId: userId }],
    }).sort({ createdAt: -1 });

    const contactsMap = new Map();
    for (const msg of messages) {
      const isOwn = idOf(msg.senderId) === userId;
      const contactId = isOwn ? idOf(msg.receiverId) : idOf(msg.senderId);
      if (!contactsMap.has(contactId)) {
        contactsMap.set(contactId, {
          _id: contactId,
          fullName: isOwn ? msg.receiverName : msg.senderName,
          avatar: isOwn ? '' : msg.senderAvatar,
          role: isOwn ? '' : msg.senderRole,
          lastMessage: msg.text,
          lastMessageTime: msg.createdAt,
          unread: 0,
        });
      }
      if (!isOwn && !msg.isRead) contactsMap.get(contactId).unread += 1;
    }
    return res.json(Array.from(contactsMap.values()));
  } catch (error) {
    return res.status(500).json({ message: 'Unable to load contacts.' });
  }
});

router.get('/unread-count/:userId', protect, async (req, res) => {
  try {
    const userId = idOf(req.user._id);
    if (idOf(req.params.userId) !== userId) {
      return res.status(403).json({ message: 'You can only view your own unread count.' });
    }
    const count = await Message.countDocuments({ receiverId: userId, isRead: false });
    return res.json({ count });
  } catch (error) {
    return res.status(500).json({ message: 'Unable to retrieve unread count.' });
  }
});

router.post('/send', protect, async (req, res) => {
  try {
    const { receiverId, receiverName, text } = req.body;
    if (!receiverId || !text?.trim()) {
      return res.status(400).json({ message: 'receiverId and non-empty text are required.' });
    }
    if (idOf(receiverId) === idOf(req.user._id)) {
      return res.status(400).json({ message: 'You cannot send a message to yourself.' });
    }
    const receiver = await User.findById(receiverId);
    if (!receiver) return res.status(404).json({ message: 'Recipient not found.' });

    const message = await Message.create({
      senderId: idOf(req.user._id),
      senderName: req.user.fullName,
      senderRole: req.user.role,
      senderAvatar: req.user.avatar || '',
      receiverId: idOf(receiver._id),
      receiverName: receiver.fullName || receiverName || '',
      text: text.trim().slice(0, 1000),
    });
    return res.status(201).json(message);
  } catch (error) {
    return res.status(500).json({ message: 'Unable to send message.' });
  }
});

router.patch('/mark-read', protect, async (req, res) => {
  try {
    const { senderId } = req.body;
    if (!senderId) return res.status(400).json({ message: 'senderId is required.' });
    await Message.updateMany(
      { senderId: idOf(senderId), receiverId: idOf(req.user._id), isRead: false },
      { $set: { isRead: true } }
    );
    return res.json({ message: 'Messages marked as read.' });
  } catch (error) {
    return res.status(500).json({ message: 'Unable to mark messages as read.' });
  }
});

router.get('/users', protect, async (req, res) => {
  try {
    const { Client, Labour } = await import('../models/User.js');
    const clients = await Client.find({}, 'fullName email avatar role _id').lean();
    const workers = await Labour.find({}, 'fullName email avatar occupation role _id').lean();
    return res.json([...clients, ...workers].filter((user) => idOf(user._id) !== idOf(req.user._id)));
  } catch (error) {
    return res.status(500).json({ message: 'Unable to load users.' });
  }
});

export default router;
