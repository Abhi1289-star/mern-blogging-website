import express from 'express';
import mongoose from 'mongoose';
import dotenv from 'dotenv';
import bcrypt from 'bcrypt';
import { nanoid } from 'nanoid';
import jwt from 'jsonwebtoken';

// Schema Import
import User from './Schema/User.js';

dotenv.config();

const server = express();
let PORT = 3000;

let emailRegex = /^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,3})+$/;
let passwordRegex = /^(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{6,20}$/;

server.use(express.json());

mongoose.connect(process.env.DB_LOCATION, {
    autoIndex: true,
});

// ✅ FIXED: jwt.sign
const formatDatatoSend = (user) => {
    const access_token = jwt.sign(
        { id: user._id },
        process.env.SECRET_ACCESS_KEY
    );

    return {
        access_token,
        profile_img: user.personal_info.profile_img,
        username: user.personal_info.username,
        fullname: user.personal_info.fullname,
    };
};

const generateUsername = async (email) => {
    let username = email.split("@")[0];

    let isUsernamenotUnique = await User.exists({
        "personal_info.username": username
    }).then((result) => result);

    isUsernamenotUnique ? username += nanoid().substring(0, 5) : "";

    return username;
};

server.post("/signup", (req, res) => {

    let { fullname, email, password } = req.body;

    if (!fullname || fullname.length < 3) {
        return res.status(403).json({ "error": "Name must be at least 3 characters long" });
    }

    if (!email || !email.length) {
        return res.status(403).json({ "error": "Email is required" });
    }

    if (!emailRegex.test(email)) {
        return res.status(403).json({ "error": "Invalid email format" });
    }

    if (!passwordRegex.test(password)) {
        return res.status(403).json({
            "error": "Password must be 6 to 20 characters long and contain at least one numeric digit, one uppercase and one lowercase letter"
        });
    }

    bcrypt.hash(password, 10, async (err, hashed_pass) => {

        if (err) {
            return res.status(500).json({ "error": "Password hashing failed" });
        }

        let username = await generateUsername(email);

        let user = new User({
            personal_info: {
                fullname,
                email,
                password: hashed_pass,
                username,
            }
        });

        user.save()
            .then((u) => {
                return res.status(200).json(formatDatatoSend(u));
            })
            .catch((err) => {
                if (err.code === 11000) {
                    return res.status(500).json({ "error": "User with this email already exists" });
                }
                return res.status(500).json({ "error": "Internal server error" });
            });
    });
});

server.post("/signin", (req, res) => {
    let { email, password } = req.body;

    User.findOne({ "personal_info.email": email })
        .then((user) => {
            if (!user) {
                return res.status(403).json({ "error": "User not found" });
            }

            bcrypt.compare(password, user.personal_info.password, (err, result) => {
                if (err || !result) {
                    return res.status(403).json({ "error": "Incorrect password" });
                }

                return res.status(200).json(formatDatatoSend(user));
            });
        })
        .catch(err => {
            console.log(err);
            return res.status(500).json({ "error": err.message });
        });
});

server.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});
