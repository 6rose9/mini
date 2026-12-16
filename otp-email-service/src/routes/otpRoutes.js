const express = require("express");
const router = express.Router();
const otpService = require("../services/otpService");
const emailService = require("../services/emailService");

// Send OTP to email
router.post("/send", async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({ error: "Email is required" });
    }

    const otp = await otpService.generateOtp(email);
    await emailService.sendOtpEmail(email, otp);

    res.json({ message: "OTP sent successfully", email });
  } catch (err) {
    console.error("Error sending OTP:", err);
    res.status(500).json({ error: "Failed to send OTP" });
  }
});

// Verify OTP
router.post("/verify", async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({ error: "Email and OTP are required" });
    }

    const result = await otpService.verifyOtp(email, otp);

    if (result.valid) {
      return res.json({ message: "OTP verified successfully" });
    }

    res.status(400).json({ error: result.reason });
  } catch (err) {
    console.error("Error verifying OTP:", err);
    res.status(500).json({ error: "Failed to verify OTP" });
  }
});

module.exports = router;
