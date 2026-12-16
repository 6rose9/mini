require("dotenv").config();
const express = require("express");
const otpRoutes = require("./routes/otpRoutes");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

app.use("/api/otp", otpRoutes);

app.get("/", (req, res) => {
  res.json({ message: "OTP Email Service is running" });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});

process.on("SIGINT", async () => {
  const { redis } = require("./services/otpService");
  await redis.quit();
  process.exit(0);
});
