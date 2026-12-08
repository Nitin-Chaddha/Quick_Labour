import mongoose from 'mongoose';

const connectDB = async () => {
  const uri = process.env.MONGO_URI;
  if (!uri) {
    throw new Error('MONGO_URI is missing. Add it to quicklabour-backend/.env.');
  }

  try {
    const connection = await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 10000,
    });
    console.log(`MongoDB connected: ${connection.connection.host}`);
    return connection;
  } catch (error) {
    // Never log the connection URI; it may contain credentials.
    throw new Error(`MongoDB connection failed: ${error.message}`);
  }
};

export default connectDB;
