const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const multer = require("multer");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const UPLOAD_DIR = path.join(DATA_DIR, "proofs");
const DB_FILE = path.join(DATA_DIR, "db.json");

const ADMIN_KEY = process.env.ADMIN_KEY;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_KEY || !SESSION_SECRET) {
    console.error("Set ADMIN_KEY and SESSION_SECRET environment variables.");
    process.exit(1);
}

// CREATE STORAGE FOLDERS

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(
        DB_FILE,
        JSON.stringify({
            users: [],
            deposits: [],
            spins: []
        }, null, 2)
    );
}

// DATABASE FUNCTIONS

function readDB() {
    try {
        return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    } catch (err) {
        console.error("Database error:", err);
        throw new Error("Database unavailable");
    }
}

function writeDB(db) {
    const temp = DB_FILE + ".tmp";

    fs.writeFileSync(temp, JSON.stringify(db, null, 2));
    fs.renameSync(temp, DB_FILE);
}

// GENERAL FUNCTIONS

function id() {
    return crypto.randomBytes(12).toString("hex");
}

function hashPin(pin, salt) {
    return crypto.scryptSync(pin, salt, 64).toString("hex");
}

function safeEqual(a, b) {
    const aa = Buffer.from(String(a));
    const bb = Buffer.from(String(b));

    return aa.length === bb.length &&
        crypto.timingSafeEqual(aa, bb);
}

// LOGIN TOKEN

function makeToken(userId) {
    const payload = Buffer.from(
        JSON.stringify({
            sub: userId,
            exp: Date.now() + 7 * 24 * 60 * 60 * 1000
        })
    ).toString("base64url");

    const signature = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    return payload + "." + signature;
}

function verifyToken(token) {
    if (!token || !token.includes(".")) return null;

    const [payload, signature] = token.split(".");

    const expected = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    if (!safeEqual(signature, expected)) return null;

    try {
        const data = JSON.parse(
            Buffer.from(payload, "base64url").toString("utf8")
        );

        if (!data.sub || data.exp < Date.now()) return null;

        return data.sub;

    } catch {
        return null;
    }
}

// CUSTOMER AUTHENTICATION

function auth(req, res, next) {
    const token = (req.headers.authorization || "")
        .replace(/^Bearer\s+/i, "");

    const userId = verifyToken(token);

    if (!userId) {
        return res.status(401).json({
            error: "Please log in again."
        });
    }

    const db = readDB();

    const user = db.users.find(u => u.id === userId);

    if (!user) {
        return res.status(401).json({
            error: "Account not found."
        });
    }

    req.user = user;
    next();
}

// ADMIN AUTHENTICATION

function admin(req, res, next) {
    const supplied = req.headers["x-admin-key"];

    if (!supplied || !safeEqual(supplied, ADMIN_KEY)) {
        return res.status(401).json({
            error: "Admin access denied."
        });
    }

    next();
}

function publicUser(user) {
    return {
        id: user.id,
        phone: user.phone,
        balance: user.balance
    };
}

// SECURITY AND MIDDLEWARE

app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: {
        policy: "same-origin"
    }
}));

app.use(cors({
    origin: process.env.ALLOWED_ORIGIN || true
}));

app.use(express.json({
    limit: "100kb"
}));

app.use(express.static(
    path.join(__dirname, "public")
));

const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: "draft-7",
    legacyHeaders: false
});

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: "draft-7",
    legacyHeaders: false
});

app.use("/api", generalLimiter);

// SCREENSHOT UPLOAD SETTINGS

const storage = multer.diskStorage({

    destination: (req, file, cb) => {
        cb(null, UPLOAD_DIR);
    },

    filename: (req, file, cb) => {
        cb(
            null,
            crypto.randomBytes(16).toString("hex") +
            path.extname(file.originalname).toLowerCase()
        );
    }

});

const upload = multer({

    storage,

    limits: {
        fileSize: 5 * 1024 * 1024,
        files: 1
    },

    fileFilter: (req, file, cb) => {

        const allowed = [
            "image/jpeg",
            "image/png",
            "image/webp"
        ];

        if (!allowed.includes(file.mimetype)) {
            return cb(
                new Error("Upload a JPG, PNG or WEBP screenshot.")
            );
        }

        cb(null, true);
    }

});

// =====================================
// CUSTOMER REGISTRATION
// =====================================

app.post("/api/register", loginLimiter, (req, res) => {

    const phone = String(req.body.phone || "").trim();
    const pin = String(req.body.pin || "");

    if (!/^\d{10}$/.test(phone)) {
        return res.status(400).json({
            error: "Enter a valid 10-digit phone number."
        });
    }

    if (!/^\d{4,8}$/.test(pin)) {
        return res.status(400).json({
            error: "PIN must contain 4 to 8 digits."
        });
    }

    const db = readDB();

    if (db.users.some(u => u.phone === phone)) {
        return res.status(409).json({
            error: "This phone number already has an account."
        });
    }

    const salt = crypto.randomBytes(16).toString("hex");

    const user = {
        id: id(),
        phone,
        salt,
        pinHash: hashPin(pin, salt),
        balance: 0,
        createdAt: new Date().toISOString()
    };

    db.users.push(user);

    writeDB(db);

    res.json({
        token: makeToken(user.id),
        user: publicUser(user)
    });

});

// =====================================
// CUSTOMER LOGIN
// =====================================

app.post("/api/login", loginLimiter, (req, res) => {

    const phone = String(req.body.phone || "").trim();
    const pin = String(req.body.pin || "");

    const db = readDB();

    const user = db.users.find(u => u.phone === phone);

    if (
        !user ||
        !safeEqual(hashPin(pin, user.salt), user.pinHash)
    ) {
        return res.status(401).json({
            error: "Phone number or PIN is incorrect."
        });
    }

    res.json({
        token: makeToken(user.id),
        user: publicUser(user)
    });

});

// =====================================
// CUSTOMER ACCOUNT
// =====================================

app.get("/api/me", auth, (req, res) => {

    res.json({
        user: publicUser(req.user)
    });

});

// =====================================
// CUSTOMER DEPOSIT SUBMISSION
// =====================================

app.post(
    "/api/deposits",
    auth,
    upload.single("proof"),
    (req, res) => {

        const amount = Number(req.body.amount);

        const reference = String(
            req.body.reference || ""
        ).trim();

        if (
            !Number.isFinite(amount) ||
            amount < 1 ||
            amount > 100000
        ) {

            if (req.file) {
                fs.unlinkSync(req.file.path);
            }

            return res.status(400).json({
                error: "Enter a deposit amount between GH₵1 and GH₵100,000."
            });
        }

        if (
            reference.length < 4 ||
            reference.length > 80
        ) {

            if (req.file) {
                fs.unlinkSync(req.file.path);
            }

            return res.status(400).json({
                error: "Enter a valid transaction reference."
            });
        }

        if (!req.file) {
            return res.status(400).json({
                error: "Upload your payment screenshot."
            });
        }

        const db = readDB();

        const deposit = {

            id: id(),

            userId: req.user.id,

            phone: req.user.phone,

            amount: Number(amount.toFixed(2)),

            reference,

            proofFile: req.file.filename,

            status: "pending",

            createdAt: new Date().toISOString(),

            reviewedAt: null

        };

        db.deposits.push(deposit);

        writeDB(db);

        res.status(201).json({

            message:
                "Proof submitted. Your deposit is pending manual review. Credits are not added until approval.",

            deposit: {
                id: deposit.id,
                amount: deposit.amount,
                status: deposit.status,
                createdAt: deposit.createdAt
            }

        });

    }
);

// =====================================
// CUSTOMER DEPOSIT HISTORY
// =====================================

app.get("/api/deposits/mine", auth, (req, res) => {

    const db = readDB();

    const deposits = db.deposits

        .filter(d => d.userId === req.user.id)

        .sort((a, b) =>
            b.createdAt.localeCompare(a.createdAt)
        )

        .map(({
            id,
            amount,
            reference,
            status,
            createdAt,
            reviewedAt
        }) => ({
            id,
            amount,
            reference,
            status,
            createdAt,
            reviewedAt
        }));

    res.json({
        deposits
    });

});

// =====================================
// JACKPOT SPIN
// =====================================

app.post("/api/spin", auth, (req, res) => {

    const amount = Number(req.body.bet);

    if (
        !Number.isInteger(amount) ||
        amount < 1 ||
        amount > 1000
    ) {
        return res.status(400).json({
            error: "Choose a valid bet between 1 and 1,000 credits."
        });
    }

    const db = readDB();

    const user = db.users.find(
        u => u.id === req.user.id
    );

    if (user.balance < amount) {
        return res.status(400).json({
            error: "Insufficient approved credit."
        });
    }

    // Deduct the play amount

    user.balance -= amount;

    // Server selects the winning toy

    const winningIndex = crypto.randomInt(0, 8);

    const selectedIndex = Number(
        req.body.selectedIndex
    );

    const won =
        Number.isInteger(selectedIndex) &&
        selectedIndex >= 0 &&
        selectedIndex < 8 &&
        selectedIndex === winningIndex;

    // Matching toy pays 10 times the bet

    const payout = won ? amount * 10 : 0;

    user.balance += payout;

    const spin = {

        id: id(),

        userId: user.id,

        bet: amount,

        selectedIndex,

        winningIndex,

        won,

        payout,

        createdAt: new Date().toISOString()

    };

    db.spins.push(spin);

    writeDB(db);

    res.json({

        won,

        winningIndex,

        payout,

        balance: user.balance,

        resultName: [
            "Teddy Bear",
            "Toy Car",
            "Robot",
            "Doll",
            "Ball",
            "Dinosaur",
            "Toy Train",
            "Duck"
        ][winningIndex]

    });

});

// =====================================
// ADMIN: VIEW ALL DEPOSITS
// =====================================

app.get("/api/admin/deposits", admin, (req, res) => {

    const db = readDB();

    const deposits = db.deposits

        .slice()

        .sort((a, b) =>
            b.createdAt.localeCompare(a.createdAt)
        )

        .map(d => ({

            id: d.id,

            phone: d.phone,

            amount: d.amount,

            reference: d.reference,

            status: d.status,

            createdAt: d.createdAt,

            reviewedAt: d.reviewedAt

        }));

    res.json({
        deposits
    });

});

// =====================================
// ADMIN: VIEW PAYMENT SCREENSHOT
// =====================================

app.get(
    "/api/admin/deposits/:id/proof",
    admin,
    (req, res) => {

        const db = readDB();

        const deposit = db.deposits.find(
            d => d.id === req.params.id
        );

        if (!deposit) {
            return res.status(404).json({
                error: "Deposit not found."
            });
        }

        const file = path.join(
            UPLOAD_DIR,
            path.basename(deposit.proofFile)
        );

        if (!fs.existsSync(file)) {
            return res.status(404).json({
                error: "Proof image not found."
            });
        }

        res.sendFile(file);

    }
);

// =====================================
// ADMIN: APPROVE DEPOSIT
// =====================================

app.post(
    "/api/admin/deposits/:id/approve",
    admin,
    (req, res) => {

        const db = readDB();

        const deposit = db.deposits.find(
            d => d.id === req.params.id
        );

        if (!deposit) {
            return res.status(404).json({
                error: "Deposit not found."
            });
        }

        if (deposit.status !== "pending") {
            return res.status(409).json({
                error: "This deposit has already been reviewed."
            });
        }

        const user = db.users.find(
            u => u.id === deposit.userId
        );

        if (!user) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        // Only approval adds money to customer balance

        deposit.status = "approved";

        deposit.reviewedAt = new Date().toISOString();

        user.balance = Number(
            (user.balance + deposit.amount).toFixed(2)
        );

        writeDB(db);

        res.json({

            message: "Deposit approved and customer credited.",

            balance: user.balance

        });

    }
);

// =====================================
// ADMIN: REJECT DEPOSIT
// =====================================

app.post(
    "/api/admin/deposits/:id/reject",
    admin,
    (req, res) => {

        const db = readDB();

        const deposit = db.deposits.find(
            d => d.id === req.params.id
        );

        if (!deposit) {
            return res.status(404).json({
                error: "Deposit not found."
            });
        }

        if (deposit.status !== "pending") {
            return res.status(409).json({
                error: "This deposit has already been reviewed."
            });
        }

        deposit.status = "rejected";

        deposit.reviewedAt = new Date().toISOString();

        // No credit is added when rejected

        writeDB(db);

        res.json({

            message: "Deposit rejected. No credit was added."

        });

    }
);

// =====================================
// ADMIN: WEBSITE SUMMARY
// =====================================

app.get("/api/admin/summary", admin, (req, res) => {

    const db = readDB();

    res.json({

        users: db.users.length,

        pending: db.deposits.filter(
            d => d.status === "pending"
        ).length,

        approved: db.deposits.filter(
            d => d.status === "approved"
        ).length,

        rejected: db.deposits.filter(
            d => d.status === "rejected"
        ).length

    });

});

// =====================================
// WEBSITE PAGE
// =====================================

app.get("*", (req, res) => {

    res.sendFile(
        path.join(__dirname, "public", "index.html")
    );

});

// =====================================
// ERROR HANDLING
// =====================================

app.use((err, req, res, next) => {

    console.error(err);

    const message =
        err instanceof multer.MulterError
            ? (
                err.code === "LIMIT_FILE_SIZE"
                    ? "Screenshot must be 5MB or smaller."
                    : "Upload failed."
            )
            : (
                err.message || "Server error."
            );

    res.status(400).json({
        error: message
    });

});

// =====================================
// START SERVER
// =====================================

app.listen(PORT, () => {

    console.log(
        `TOY JACKPOT website running on port ${PORT}`
    );

});
