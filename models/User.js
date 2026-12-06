const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: [true, "Name is required"], trim: true, maxlength: 50 },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^\S+@\S+\.\S+$/, "Please enter a valid email"],
    },
    password: { type: String, required: true, minlength: 6, select: false },
    phone: { type: String, default: "" },
    bio: { type: String, default: "", maxlength: 200 },
    role: { type: String, enum: ["user", "admin"], default: "user" },
    // Extra info stored for every user
    lastLogin: { type: Date },
    loginCount: { type: Number, default: 0 },
    lastLoginIp: { type: String, default: "" },
    lastLoginDevice: { type: String, default: "" },
    registeredIp: { type: String, default: "" },
  },
  { timestamps: true } // adds createdAt + updatedAt
);

userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

userSchema.methods.matchPassword = function (plain) {
  return bcrypt.compare(plain, this.password);
};

module.exports = mongoose.models.User || mongoose.model("User", userSchema);
