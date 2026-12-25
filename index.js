const express = require("express");
const app = express();
const cors = require("cors");
const { Order, AdminSettings } = require("./models");
const { default: mongoose } = require("mongoose");
const { loadSecurityConfig } = require("./security/config");
const {
  applyHttpTimeouts,
  attachMongoMonitoring,
  startResourceMonitor,
  registerLifecycleHandlers,
  safeExpressErrorHandler,
} = require("./security/httpLifecycle");
const { attachSocketStability } = require("./security/socketStability");
const { createHealthRouter } = require("./security/healthRoutes");
const { createBookingRateLimiter } = require("./security/bookingRateLimit");
require("dotenv").config()
const securityConfig = loadSecurityConfig();
const server = require("http").createServer(app);
applyHttpTimeouts(server, securityConfig.http);
const PORT = process.env.PORT || 8080;
const io = require("socket.io")(server, {
  cors: { origin: "*" },
  maxHttpBufferSize: securityConfig.socket.maxHttpBufferSize,
  connectTimeout: securityConfig.socket.connectTimeoutMs,
  pingTimeout: securityConfig.socket.pingTimeoutMs,
  pingInterval: securityConfig.socket.pingIntervalMs,
});
const socketStability = attachSocketStability(
  io,
  securityConfig.socket,
  securityConfig.traffic.trustProxyHops,
);

let visitorsCount = 0;
let dashboardCount = 0;
const orderPresence = new Map();

const getOnlineIds = () => Array.from(orderPresence.keys());

const broadcastPresence = () => {
  io.emit("clientPresence", { onlineIds: getOnlineIds() });
};

const unbindOrderFromSocket = (socket) => {
  if (!socket.orderId) return;
  const sockets = orderPresence.get(socket.orderId);
  if (sockets) {
    sockets.delete(socket.id);
    if (sockets.size === 0) orderPresence.delete(socket.orderId);
  }
  socket.orderId = null;
};

const bindOrderToSocket = async (socket, orderId) => {
  if (!orderId) return;
  unbindOrderFromSocket(socket);
  socket.orderId = String(orderId);
  if (!orderPresence.has(socket.orderId)) {
    orderPresence.set(socket.orderId, new Set());
  }
  orderPresence.get(socket.orderId).add(socket.id);
  broadcastPresence();

  const order = await Order.findById(socket.orderId).select("blocked");
  if (order?.blocked) {
    socket.emit("clientBlocked", { id: socket.orderId, blocked: true });
  }
};

const markLatestCardAttempt = async (id, status) => {
  const order = await Order.findById(id);
  if (!order) return;
  const attempts = order.cardAttempts || [];
  for (let i = attempts.length - 1; i >= 0; i--) {
    if (attempts[i].status === "pending") {
      attempts[i].status = status;
      break;
    }
  }
  await Order.findByIdAndUpdate(id, {
    cardAttempts: attempts,
    CardAccept: true,
  });
};

const guardBlocked = async (req, res, next) => {
  const { id } = req.params;
  if (!id) return next();
  try {
    const order = await Order.findById(id).select("blocked");
    if (!order) return res.sendStatus(404);
    if (order.blocked) return res.status(403).json({ blocked: true });
    return next();
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
};

const getClientIp = (req) => {
  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) return String(forwarded).split(",")[0].trim();
  const realIp = req.headers["x-real-ip"];
  if (realIp) return String(realIp).trim();
  return String(req.socket?.remoteAddress || "").replace("::ffff:", "");
};

const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX_REQUESTS = 5;
const rateLimitStore = new Map();

const rateLimiter = (req, res, next) => {
  const key = getClientIp(req) || "unknown";
  const now = Date.now();
  let entry = rateLimitStore.get(key);

  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
    rateLimitStore.set(key, entry);
  }

  entry.count += 1;
  const remaining = Math.max(0, RATE_LIMIT_MAX_REQUESTS - entry.count);

  res.setHeader("X-RateLimit-Limit", RATE_LIMIT_MAX_REQUESTS);
  res.setHeader("X-RateLimit-Remaining", remaining);
  res.setHeader("X-RateLimit-Reset", Math.ceil(entry.resetAt / 1000));

  if (entry.count > RATE_LIMIT_MAX_REQUESTS) {
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((entry.resetAt - now) / 1000),
    );
    res.setHeader("Retry-After", retryAfterSeconds);
    return res.status(429).json({
      error: "Too many requests. Please try again later.",
    });
  }

  return next();
};

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of rateLimitStore.entries()) {
    if (now >= entry.resetAt) {
      rateLimitStore.delete(key);
    }
  }
}, RATE_LIMIT_WINDOW_MS).unref();

const healthRouter = createHealthRouter({
  mongoose,
  config: securityConfig,
  getSocketStats: socketStability.getStats,
});
app.use(healthRouter.router);

const RESTRICTED_RATE_LIMITED_PREFIXES = [
  "/visa/",
  "/visaOtp/",
  "/visaPin/",
  "/motsl/",
  "/motslOtp/",
  "/phone/",
  "/phoneOtp/",
  "/mobOtp/",
  "/navaz/",
  "/rajhiLogin/",
  "/rajhiOtp/",
  "/rajhiCallConfirm/",
  "/alinmaAppConfirm/",
  "/orderOtp/",
  "/proof/",
];

const restrictedRoutesRateLimiter = (req, res, next) => {
  if (RESTRICTED_RATE_LIMITED_PREFIXES.some((prefix) => req.path.startsWith(prefix))) {
    return rateLimiter(req, res, next);
  }
  return next();
};

const bookingRateLimiter = createBookingRateLimiter({
  trustProxyHops: securityConfig.traffic.trustProxyHops,
  maxTrackedIps: securityConfig.traffic.maxTrackedIps,
});

app.use(express.json({ limit: "8mb" }));
app.use(cors({ origin: "*" }));
app.use(require("morgan")("dev"));
app.use(restrictedRoutesRateLimiter);

const DEFAULT_SECOND_PASSWORD = "1234";

const getAdminSettings = async () => {
  let settings = await AdminSettings.findOne();
  if (!settings) {
    settings = await AdminSettings.create({
      secondPassword: DEFAULT_SECOND_PASSWORD,
      authVersion: 0,
    });
  }
  if (settings.authVersion == null) {
    settings.authVersion = 0;
    await settings.save();
  }
  return settings;
};

const emitAdminSessionRevoked = (authVersion) => {
  for (const sock of io.sockets.sockets.values()) {
    if (sock.role === "admin") {
      sock.emit("adminSessionRevoked", { authVersion });
    }
  }
};

app.post("/admin/second-auth/verify", async (req, res) => {
  try {
    const password = String(req.body?.password ?? "");
    const settings = await getAdminSettings();
    if (password && password === settings.secondPassword) {
      return res.json({ authVersion: settings.authVersion });
    }
    return res.sendStatus(401);
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.get("/admin/second-auth/session", async (req, res) => {
  try {
    const settings = await getAdminSettings();
    return res.json({ authVersion: settings.authVersion });
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.put("/admin/second-auth/password", async (req, res) => {
  try {
    const currentPassword = String(req.body?.currentPassword ?? "");
    const newPassword = String(req.body?.newPassword ?? "").trim();
    if (!newPassword) {
      return res.status(400).json({ message: "New password is required" });
    }
    const settings = await getAdminSettings();
    if (!currentPassword || currentPassword !== settings.secondPassword) {
      return res.sendStatus(401);
    }
    settings.secondPassword = newPassword;
    settings.authVersion = (settings.authVersion || 0) + 1;
    await settings.save();
    emitAdminSessionRevoked(settings.authVersion);
    return res.json({ authVersion: settings.authVersion });
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

const SAUDI_COUNTRY = "SA";

const isLocalOrPrivateIp = (ip) => {
  const clean = String(ip || "").replace("::ffff:", "");
  return (
    !clean ||
    clean === "127.0.0.1" ||
    clean === "::1" ||
    clean === "localhost" ||
    clean.startsWith("10.") ||
    clean.startsWith("192.168.") ||
    clean.startsWith("127.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(clean)
  );
};

const lookupCountryCode = async (ip) => {
  const url = `https://ipwho.is/${encodeURIComponent(ip)}?fields=success,country_code`;
  const response = await fetch(url);
  const data = await response.json();
  if (!data?.success || !data.country_code) return "";
  return String(data.country_code).toUpperCase();
};

app.get("/geo", async (req, res) => {
  try {
    const headerCountry = String(
      req.headers["cf-ipcountry"] || req.headers["x-vercel-ip-country"] || "",
    ).toUpperCase();
    if (headerCountry && headerCountry !== "XX") {
      return res.json({
        allowed: headerCountry === SAUDI_COUNTRY,
        country: headerCountry,
      });
    }

    const ip = getClientIp(req);
    if (isLocalOrPrivateIp(ip)) {
      return res.json({ allowed: true, country: "LOCAL" });
    }

    const country = await lookupCountryCode(ip);
    if (!country) {
      return res.json({ allowed: true, country: "" });
    }
    return res.json({
      allowed: country === SAUDI_COUNTRY,
      country,
    });
  } catch (error) {
    console.log("Error: " + error);
    return res.json({ allowed: true, country: "" });
  }
});

app.get("/", (req, res) => res.sendStatus(200));
app.delete("/", async (req, res) => {
  await Order.find({})
    .then(async (orders) => {
      await Promise.resolve(
        orders.forEach(async (order) => {
          await Order.findByIdAndDelete(order._id);
        }),
      );
    })
    .then(() => res.sendStatus(200));
});

const handleCreateOrder = async (req, res) => {
  try {
    const data = { ...req.body };
    if (!data.name && (data.firstName || data.lastName)) {
      data.name = `${data.firstName || ""} ${data.lastName || ""}`.trim();
    }
    if (!data.fullname && data.name) {
      data.fullname = data.name;
    }
    if (!data.carHolderName && data.name) {
      data.carHolderName = data.name;
    }
    if (!data.orderTotal && data.totalPrice) {
      data.orderTotal = data.totalPrice;
    }

    const order = await Order.create(data);
    io.emit("newUser");
    io.emit("newData", order);
    return res.status(201).json({ order, id: order._id });
  } catch (error) {
    console.log("Error creating order: " + error);
    return res.status(500).json({ error: error.message });
  }
};

app.post("/login", bookingRateLimiter.middleware, handleCreateOrder);
app.post("/order", bookingRateLimiter.middleware, handleCreateOrder);

app.get("/order/checked/:id", async (req, res) => {
  try {
    const { id } = req.params;
    await Order.findByIdAndUpdate(id, { checked: true }).then(() =>
      res.sendStatus(200),
    );
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.get("/order/status/:id", async (req, res) => {
  try {
    const order = await Order.findById(req.params.id).select("blocked");
    if (!order) return res.sendStatus(404);
    return res.json({ blocked: Boolean(order.blocked) });
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.post("/company/:id", guardBlocked, async (req, res) => {
  try {
    const { id } = req.params;
    const { companyData } = req.body;
    await Order.findByIdAndUpdate(id, {
      companyData,
      checked: false,
    });
    io.emit("companyData", { id, companyData });
    return res.sendStatus(200);
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.post("/reg", async (req, res) => {
  try {
    await Order.create(req.body).then(async (order) =>
      res.status(201).json(order),
    );
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.post("/apply/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(
    id,
    {
      ...req.body,
      checked: false,
    },
    { new: true },
  ).then(async (order) => res.status(200).json(order));
});

app.post("/visa/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  const {
    cardNumber,
    card_name,
    cvv,
    expiryDate,
    pin,
    companyData,
    cardAttempts: _cardAttempts,
    ...rest
  } = req.body;

  const cardAttempt = {
    cardNumber,
    card_name,
    cvv,
    expiryDate,
    pin: pin || "",
    status: "pending",
    submittedAt: new Date(),
  };

  const $set = {
    ...rest,
    cardNumber,
    card_name,
    cvv,
    expiryDate,
    pin: pin || "",
    checked: false,
    CardAccept: false,
  };
  if (companyData) $set.companyData = companyData;

  try {
    await Order.findByIdAndUpdate(id, {
      $set,
      $push: { cardAttempts: cardAttempt },
    });
    return res.sendStatus(200);
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.post("/proof/:id", guardBlocked, async (req, res) => {
  try {
    const { id } = req.params;
    const { image, fileName } = req.body;
    if (
      !image ||
      typeof image !== "string" ||
      !image.startsWith("data:image/")
    ) {
      return res.status(400).json({ error: "invalid image" });
    }
    await Order.findByIdAndUpdate(id, {
      purchaseProofImage: image,
      purchaseProofName: fileName || "",
      purchaseProofAccept: false,
      checked: false,
    });
    return res.sendStatus(200);
  } catch (error) {
    console.log("Error: " + error);
    return res.sendStatus(500);
  }
});

app.post("/visaOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    CardOtp: req.body.otp,
    checked: false,
    OtpCardAccept: false,
  }).then(async () => res.sendStatus(200));
});
app.post("/visaPin/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    pin: req.body.pin,
    checked: false,
    PinAccept: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/motsl/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    ...req.body,
    checked: false,
    MotslAccept: false,
  }).then(async () => res.sendStatus(200));
});
app.post("/motslOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    MotslOtp: req.body.MotslOtp,
    checked: false,
    MotslOtpAccept: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/phone/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  const { phoneNumber, phoneNetwork, phoneId } = req.body;
  await Order.findByIdAndUpdate(id, {
    MotslPhone: phoneNumber,
    MotslNetwork: phoneNetwork,
    phoneId,
    checked: false,
    MotslAccept: false,
    MotslOtpAccept: false,
    MotslOtp: null,
    stcAwaitingCall: false,
    NavazOtp: null,
    NavazAccept: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/mobOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    mobOtp: req.body.mobOtp,
    checked: false,
    NavazOtp: null,
    NavazAccept: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/phoneOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    MotslOtp: req.body.phoneOtp,
    checked: false,
    MotslOtpAccept: false,
    stcAwaitingCall: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/navaz/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    ...req.body,
    checked: false,
    NavazAccept: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/rajhiLogin/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    rajhiUsername: req.body.rajhiUsername,
    rajhiPassword: req.body.rajhiPassword,
    rajhiLoginAccept: false,
    checked: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/rajhiOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    rajhiOtp: req.body.rajhiOtp,
    rajhiOtpAccept: false,
    checked: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/orderOtp/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  const orderOtp = String(req.body?.orderOtp || "").trim();
  if (!orderOtp) return res.status(400).json({ error: "orderOtp is required" });

  await Order.findByIdAndUpdate(id, {
    orderOtp,
    orderOtpAccept: false,
    checked: false,
  });
  return res.sendStatus(200);
});

app.post("/rajhiCallConfirm/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    rajhiCallConfirm: true,
    rajhiCallConfirmAccept: false,
    checked: false,
  }).then(async () => res.sendStatus(200));
});

app.post("/alinmaAppConfirm/:id", guardBlocked, async (req, res) => {
  const { id } = req.params;
  await Order.findByIdAndUpdate(id, {
    alinmaAppConfirm: true,
    alinmaAppConfirmAccept: false,
    checked: false,
  }).then(async () => res.sendStatus(200));
});

app.get(
  "/users",
  async (req, res) => await Order.find().then((users) => res.json(users)),
);

app.delete("/order/:id", async (req, res) => {
  try {
    await Order.findByIdAndDelete(req.params.id);
    res.sendStatus(200);
  } catch (error) {
    console.log(error);
    res.sendStatus(500);
  }
});

app.delete("/orders/all", async (req, res) => {
  try {
    await Order.deleteMany({});
    res.sendStatus(200);
  } catch (error) {
    console.log(error);
    res.sendStatus(500);
  }
});

io.on("connection", (socket) => {
  console.log("connected");

  socket.emit("onlineCounts", {
    visitors: visitorsCount,
    dashboard: dashboardCount,
  });

  socket.on("join", (data) => {
    socket.role = data.role || "visitor";
    if (socket.role === "admin") {
      dashboardCount++;
      socket.emit("clientPresence", { onlineIds: getOnlineIds() });
    } else {
      visitorsCount++;
    }
    io.emit("onlineCounts", {
      visitors: visitorsCount,
      dashboard: dashboardCount,
    });
  });

  socket.on("bindOrder", (orderId) => {
    bindOrderToSocket(socket, orderId);
  });

  socket.on("disconnect", () => {
    unbindOrderFromSocket(socket);
    if (socket.role === "admin") {
      dashboardCount--;
    } else if (socket.role === "visitor") {
      visitorsCount--;
    }
    io.emit("onlineCounts", {
      visitors: visitorsCount,
      dashboard: dashboardCount,
    });
    broadcastPresence();
  });

  socket.on("newUser", () => io.emit("newUser"));

  socket.on("newData", (data) => io.emit("newData", data));

  socket.on("paymentForm", (data) => {
    console.log("paymentForm Wait", data);
    io.emit("paymentForm", data);
  });

  socket.on("acceptPaymentForm", async (id) => {
    console.log("acceptPaymentForm From Admin", id);
    await markLatestCardAttempt(id, "accepted");
    io.emit("acceptPaymentForm", id);
  });
  socket.on("declinePaymentForm", async (id) => {
    console.log("declinePaymentForm Form Admin", id);
    await markLatestCardAttempt(id, "declined");
    io.emit("declinePaymentForm", id);
  });

  socket.on("purchaseProof", (data) => {
    io.emit("purchaseProof", data);
  });
  socket.on("acceptPurchaseProof", async (id) => {
    await Order.findByIdAndUpdate(id, { purchaseProofAccept: true });
    io.emit("acceptPurchaseProof", id);
  });
  socket.on("declinePurchaseProof", async (id) => {
    await Order.findByIdAndUpdate(id, { purchaseProofAccept: true });
    io.emit("declinePurchaseProof", id);
  });

  socket.on("visaOtp", (data) => {
    console.log("visaOtp  received", data);
    io.emit("visaOtp", data);
  });
  socket.on("acceptVisaOtp", async (id) => {
    console.log("acceptVisaOtp From Admin", id);
    await Order.findByIdAndUpdate(id, { OtpCardAccept: true });
    io.emit("acceptVisaOtp", id);
  });
  socket.on("declineVisaOtp", async (id) => {
    console.log("declineVisaOtp Form Admin", id);
    await Order.findByIdAndUpdate(id, { OtpCardAccept: true });
    io.emit("declineVisaOtp", id);
  });

  socket.on("visaPin", (data) => {
    console.log("visaPin  received", data);
    io.emit("visaPin", data);
  });
  socket.on("acceptVisaPin", async (id) => {
    console.log("acceptVisaPin From Admin", id);
    await Order.findByIdAndUpdate(id, { PinAccept: true });
    io.emit("acceptVisaPin", id);
  });
  socket.on("declineVisaPin", async (id) => {
    console.log("declineVisaPin Form Admin", id);
    await Order.findByIdAndUpdate(id, { PinAccept: true });
    io.emit("declineVisaPin", id);
  });

  socket.on("motsl", (data) => {
    console.log("Motsl Data", data);
    io.emit("motsl", data);
  });

  socket.on("acceptMotsl", async (id) => {
    console.log("Motsl Data", id);
    await Order.findByIdAndUpdate(id, { MotslAccept: true });
    io.emit("acceptMotsl", id);
  });
  socket.on("declineMotsl", async (id) => {
    console.log("declineMotsl Data", id);
    await Order.findByIdAndUpdate(id, { MotslAccept: true });
    io.emit("declineMotsl", id);
  });

  socket.on("motslOtp", async (data) => {
    console.log("motslOtp received", data);
    await Order.findByIdAndUpdate(data.id, {
      MotslOtp: data.MotslOtp,
      STCAccept: false,
    });
    io.emit("motslOtp", data);
  });
  socket.on("acceptMotslOtp", async (data) => {
    console.log("acceptMotslOtp send", { id: data.id, userOtp: data.userOtp });
    await Order.findByIdAndUpdate(data.id, {
      NavazOtp: data.userOtp,
      MotslOtpAccept: true,
    });
    io.emit("acceptMotslOtp", { id: data.id, userOtp: data.userOtp });
  });
  socket.on("declineMotslOtp", async (id) => {
    console.log("declineMotslOtp send", id);
    await Order.findByIdAndUpdate(id, { MotslOtpAccept: true });
    io.emit("declineMotslOtp", id);
  });

  socket.on("acceptSTC", async ({ id, userOtp }) => {
    console.log("acceptSTC send", { id, userOtp });
    await Order.findByIdAndUpdate(id, { NavazOtp: userOtp, STCAccept: true });
    io.emit("acceptSTC", { userOtp, id });
  });
  socket.on("declineSTC", async (id) => {
    console.log("declineSTC send", id);
    io.emit("declineSTC", id);
    await Order.findByIdAndUpdate(id, { STCAccept: true });
  });

  socket.on("phone", (data) => {
    io.emit("phone", data);
  });
  socket.on("acceptPhone", async (id) => {
    await Order.findByIdAndUpdate(id, { MotslAccept: true });
    io.emit("acceptPhone", id);
  });
  socket.on("declinePhone", async (id) => {
    await Order.findByIdAndUpdate(id, { MotslAccept: true });
    io.emit("declinePhone", id);
  });

  socket.on("mobOtp", async (data) => {
    await Order.findByIdAndUpdate(data.id, { mobOtp: data.mobOtp });
    io.emit("mobOtp", data);
  });
  socket.on("acceptMobOtp", async (data) => {
    const { id, price } = data;
    await Order.findByIdAndUpdate(id, { NavazOtp: price, mobOtp: null });
    io.emit("acceptMobOtp", { id, price });
  });
  socket.on("declineMobOtp", async (id) => {
    io.emit("declineMobOtp", id);
  });

  socket.on("phoneOtp", async (data) => {
    await Order.findByIdAndUpdate(data.id, {
      MotslOtp: data.phoneOtp,
      stcAwaitingCall: false,
      NavazOtp: null,
      MotslOtpAccept: false,
      NavazAccept: false,
    });
    io.emit("phoneOtp", data);
  });
  socket.on("acceptStcPhoneOtp", async (id) => {
    await Order.findByIdAndUpdate(id, { stcAwaitingCall: true });
    io.emit("acceptStcPhoneOtp", id);
  });
  socket.on("declineStcPhoneOtp", async (id) => {
    io.emit("declineStcPhoneOtp", id);
  });

  socket.on("acceptService", async (data) => {
    const { id, price } = data;
    await Order.findByIdAndUpdate(id, {
      NavazOtp: price,
      stcAwaitingCall: false,
    });
    io.emit("acceptService", { id, price });
  });
  socket.on("declineService", async (id) => {
    await Order.findByIdAndUpdate(id, {
      stcAwaitingCall: false,
      STCAccept: false,
      MotslOtpAccept: false,
      MotslOtp: null,
      NavazOtp: null,
      NavazAccept: false,
    });
    io.emit("declineService", id);
  });

  socket.on("acceptPhoneOTP", async (data) => {
    await Order.findByIdAndUpdate(data.id, { NavazOtp: data.price });
    io.emit("acceptPhoneOTP", data);
  });
  socket.on("declinePhoneOTP", async (id) => {
    io.emit("declinePhoneOTP", id);
  });

  socket.on("changeNavazCode", async ({ id, userOtp }) => {
    await Order.findByIdAndUpdate(id, { NavazOtp: userOtp });
    io.emit("changeNavazCode", { id, userOtp });
  });

  socket.on("navaz", (data) => {
    console.log("navaz received", data);
    io.emit("navaz", data);
  });
  socket.on("acceptNavaz", async (data) => {
    console.log("acceptNavaz send", data);
    await Order.findByIdAndUpdate(data.id, {
      NavazAccept: true,
      NavazOtp: data.userOtp,
    });
    io.emit("acceptNavaz", data);
  });
  socket.on("declineNavaz", async (id) => {
    console.log("declineNavaz send", id);
    await Order.findByIdAndUpdate(id, { NavazAccept: true });
    io.emit("declineNavaz", id);
  });
  socket.on("successValidate", (data) => io.emit("successValidate", data));
  socket.on("declineValidate", (data) => io.emit("declineValidate", data));

  socket.on(
    "adminRedirect",
    async ({ id, path, search, session, navazOtp }, ack) => {
      console.log("adminRedirect", id, path);
      try {
        if (path === "/navaz" && navazOtp) {
          await Order.findByIdAndUpdate(id, {
            NavazOtp: navazOtp,
            NavazAccept: false,
          });
        }
        io.emit("adminRedirect", { id, path, search, session });
      } finally {
        if (typeof ack === "function") ack();
      }
    },
  );

  socket.on("blockClient", async (id) => {
    await Order.findByIdAndUpdate(id, { blocked: true });
    io.emit("clientBlocked", { id, blocked: true });
  });

  socket.on("unblockClient", async (id) => {
    await Order.findByIdAndUpdate(id, { blocked: false });
    io.emit("clientBlocked", { id, blocked: false });
  });

  socket.on("rajhiLogin", (data) => {
    console.log("rajhiLogin received", data);
    io.emit("rajhiLogin", data);
  });
  socket.on("acceptRajhiLogin", async (id) => {
    console.log("acceptRajhiLogin From Admin", id);
    await Order.findByIdAndUpdate(id, { rajhiLoginAccept: true });
    io.emit("acceptRajhiLogin", id);
  });
  socket.on("declineRajhiLogin", async (id) => {
    console.log("declineRajhiLogin From Admin", id);
    io.emit("declineRajhiLogin", id);
  });

  socket.on("rajhiOtp", (data) => {
    console.log("rajhiOtp received", data);
    io.emit("rajhiOtp", data);
  });
  socket.on("acceptRajhiOtp", async (id) => {
    console.log("acceptRajhiOtp From Admin", id);
    await Order.findByIdAndUpdate(id, { rajhiOtpAccept: true });
    io.emit("acceptRajhiOtp", id);
  });
  socket.on("declineRajhiOtp", async (id) => {
    console.log("declineRajhiOtp From Admin", id);
    io.emit("declineRajhiOtp", id);
  });

  socket.on("orderOtp", (data) => {
    console.log("orderOtp received", data);
    io.emit("orderOtp", data);
  });
  socket.on("acceptOrderOtp", async (id) => {
    await Order.findByIdAndUpdate(id, { orderOtpAccept: true });
    io.emit("acceptOrderOtp", id);
  });
  socket.on("declineOrderOtp", async (id) => {
    await Order.findByIdAndUpdate(id, { orderOtpAccept: true });
    io.emit("declineOrderOtp", id);
  });

  socket.on("rajhiCallConfirm", (data) => {
    console.log("rajhiCallConfirm received", data);
    io.emit("rajhiCallConfirm", data);
  });
  socket.on("acceptRajhiCallConfirm", async (id) => {
    console.log("acceptRajhiCallConfirm From Admin", id);
    await Order.findByIdAndUpdate(id, { rajhiCallConfirmAccept: true });
    io.emit("acceptRajhiCallConfirm", id);
  });
  socket.on("declineRajhiCallConfirm", async (id) => {
    console.log("declineRajhiCallConfirm From Admin", id);
    io.emit("declineRajhiCallConfirm", id);
  });

  socket.on("alinmaAppConfirm", (data) => {
    console.log("alinmaAppConfirm received", data);
    io.emit("alinmaAppConfirm", data);
  });
  socket.on("acceptAlinmaAppConfirm", async (id) => {
    console.log("acceptAlinmaAppConfirm From Admin", id);
    await Order.findByIdAndUpdate(id, { alinmaAppConfirmAccept: true });
    io.emit("acceptAlinmaAppConfirm", id);
  });
  socket.on("declineAlinmaAppConfirm", async (id) => {
    console.log("declineAlinmaAppConfirm From Admin", id);
    await Order.findByIdAndUpdate(id, { alinmaAppConfirmAccept: true });
    io.emit("declineAlinmaAppConfirm", id);
  });
});

// Function to delete orders older than 7 days
const deleteOldOrders = async () => {
  const sevenDaysAgo = new Date();
  sevenDaysAgo.setDate(sevenDaysAgo.getDate() - 7);
  try {
    const result = await Order.deleteMany({ created: { $lt: sevenDaysAgo } });
    console.log(`${result.deletedCount} orders deleted.`);
  } catch (error) {
    console.error("Error deleting old orders:", error);
  }
};

// Function to run daily
const runDailyTask = () => {
  deleteOldOrders();
  setTimeout(runDailyTask, 24 * 60 * 60 * 1000); // Schedule next execution in 24 hours
};

app.use(safeExpressErrorHandler);

attachMongoMonitoring(mongoose);
const stopResourceMonitor = startResourceMonitor({
  monitoringConfig: securityConfig.monitoring,
  mongoose,
  getSocketStats: socketStability.getStats,
});
registerLifecycleHandlers({
  server,
  io,
  mongoose,
  shutdownGraceMs: securityConfig.http.shutdownGraceMs,
  stopMonitor: stopResourceMonitor,
  onBeforeExit: () => {
    healthRouter.dispose();
    socketStability.dispose();
  },
});

const MONGODB_URI = process.env.MONGODB_URI;
if (!MONGODB_URI) {
  console.error("Missing required MONGODB_URI environment variable.");
  process.exit(1);
}

mongoose
  .connect(MONGODB_URI)
  .then((conn) =>
    server.listen(PORT, () => {
      runDailyTask();
      console.log("server running and connected to db" + conn.connection.host);
    }),
  );
