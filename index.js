'use strict';

/*
 * 360Pin backend
 *  - Verifies Firebase Authentication ID tokens (no service-account key needed)
 *  - Uploads images to Cloudinary in real time and saves each post in Postgres (Neon)
 *  - Serves the feed (/images) and search (/api/search)
 *  - Lets only the owner delete a post (removes it from Cloudinary and the database)
 *
 * Credentials are hard-coded below on purpose, so keep this repository PRIVATE.
 */

const express = require('express');
const multer = require('multer');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');
const { v2: cloudinary } = require('cloudinary');
const { Pool } = require('pg');

// ============================================================
// CREDENTIALS - hard-coded on purpose. Do not publish this file.
// ============================================================

// Firebase project that the app signs users in with (used to verify login tokens)
const FIREBASE_PROJECT_ID = 'zeno-cc045';

// Cloudinary
const CLOUDINARY_CONFIG = {
    cloud_name: 'qgtma8wv',
    api_key: '226171487848885',
    api_secret: 'MSJO8EKk5EnrCMp4hgQouDMl3bw',
    secure: true
};
const FOLDER = '360pin';

// Neon PostgreSQL
const DATABASE_URL = 'postgresql://neondb_owner:npg_NlGXs2B7pmQA@ep-hidden-cloud-b54mqwy4.c-7.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require';

// Web origins allowed to call this API. Empty = allow any origin.
const ORIGINS = [];

// Render sets PORT automatically
const PORT = process.env.PORT || 3000;

admin.initializeApp({ projectId: FIREBASE_PROJECT_ID });

cloudinary.config(CLOUDINARY_CONFIG);

const pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: { rejectUnauthorized: true },
    max: 5,
    connectionTimeoutMillis: 10000
});

// ---------------------------------------------------------------- middleware
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({
    origin(origin, callback) {
        if (!origin || ORIGINS.length === 0 || ORIGINS.includes(origin)) return callback(null, true);
        return callback(new Error('Origin not allowed'));
    },
    maxAge: 86400
}));
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 600, standardHeaders: true, legacyHeaders: false }));
const uploadLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false,
    message: { error: 'Too many uploads. Please try again later.' }
});

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024, files: 1 },
    fileFilter(req, file, callback) {
        const ok = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(file.mimetype);
        if (!ok) return callback(new Error('Only JPEG, PNG, WEBP and GIF images are allowed.'));
        callback(null, true);
    }
});

// ------------------------------------------------------------------- helpers
const clean = (v, max) => typeof v === 'string'
    ? v.replace(/[\u0000-\u001f\u007f<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, max)
    : '';

function clampInt(value, min, max, fallback) {
    const n = parseInt(value, 10);
    if (isNaN(n)) return fallback;
    return Math.min(max, Math.max(min, n));
}

function looksLikeImage(buf) {
    if (!buf || buf.length < 12) return false;
    const head = buf.subarray(0, 12);
    return (head[0] === 0xff && head[1] === 0xd8) ||                                   // JPEG
        (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) ||  // PNG
        (head.toString('ascii', 0, 4) === 'RIFF' && head.toString('ascii', 8, 12) === 'WEBP') ||
        head.toString('ascii', 0, 3) === 'GIF';
}

function baseUsername(email) {
    let name = String(email).split('@')[0].toLowerCase()
        .replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24);
    if (name.length < 3) name = (name + 'user').slice(0, 24);
    return name;
}

const publicPost = r => ({
    id: String(r.id),
    title: r.title,
    description: r.description,
    publisherName: r.username,
    imageUrl: r.image_url,
    width: r.width,
    height: r.height,
    tags: r.tags || [],
    createdAt: r.created_at
});

// ------------------------------------------------------------------ database
async function initializeDatabase() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            firebase_uid TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
    await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (LOWER(username))');
    await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique ON users (LOWER(email))');
    await pool.query(`
        CREATE TABLE IF NOT EXISTS posts (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            firebase_uid TEXT NOT NULL REFERENCES users(firebase_uid) ON DELETE CASCADE,
            username TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            image_url TEXT NOT NULL,
            cloudinary_public_id TEXT NOT NULL UNIQUE,
            width INTEGER,
            height INTEGER,
            tags TEXT[] DEFAULT '{}',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
    await pool.query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT ''");
    await pool.query('ALTER TABLE posts ADD COLUMN IF NOT EXISTS width INTEGER');
    await pool.query('ALTER TABLE posts ADD COLUMN IF NOT EXISTS height INTEGER');
    await pool.query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS tags TEXT[] DEFAULT '{}'");
    await pool.query('CREATE INDEX IF NOT EXISTS posts_created_idx ON posts (created_at DESC, id DESC)');
    console.log('Database is ready.');
}

// -------------------------------------------------------------- authentication
async function verifyAuth(req, res, next) {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Please log in to continue.' });
    }
    try {
        req.user = await admin.auth().verifyIdToken(header.substring(7).trim());
        next();
    } catch (error) {
        return res.status(401).json({ error: 'Your session expired. Please log in again.' });
    }
}

async function getOrCreateProfile(user) {
    const email = (user.email || '').trim().toLowerCase();
    if (!email) {
        const err = new Error('Your account needs an email address.');
        err.status = 400;
        throw err;
    }

    const found = await pool.query(
        'SELECT firebase_uid, username, email FROM users WHERE firebase_uid = $1', [user.uid]);
    if (found.rowCount > 0) {
        const row = found.rows[0];
        if (row.email !== email) {
            await pool.query('UPDATE users SET email = $2, updated_at = NOW() WHERE firebase_uid = $1', [user.uid, email]);
        }
        return row;
    }

    const base = baseUsername(email);
    for (let attempt = 0; attempt < 6; attempt++) {
        const name = attempt === 0 ? base : base.slice(0, 24) + String(1000 + Math.floor(Math.random() * 9000));
        try {
            const created = await pool.query(
                'INSERT INTO users (firebase_uid, username, email) VALUES ($1, $2, $3) RETURNING firebase_uid, username, email',
                [user.uid, name, email]);
            return created.rows[0];
        } catch (err) {
            if (err.code !== '23505') throw err;
            const constraint = String(err.constraint || '');
            if (constraint === 'users_pkey') {
                const again = await pool.query(
                    'SELECT firebase_uid, username, email FROM users WHERE firebase_uid = $1', [user.uid]);
                if (again.rowCount > 0) return again.rows[0];
            }
            if (constraint.includes('email')) {
                const e = new Error('This email is already linked to another account.');
                e.status = 409;
                throw e;
            }
            // username taken: loop and try a numbered variant
        }
    }
    const e = new Error('Could not create a username. Please try again.');
    e.status = 500;
    throw e;
}

function sendError(res, error, fallback) {
    if (error && error.status) return res.status(error.status).json({ error: error.message });
    console.error(fallback + ':', error && error.message);
    return res.status(500).json({ error: fallback + '.' });
}

// -------------------------------------------------------------------- routes
app.get('/health', async (req, res) => {
    try {
        await pool.query('SELECT 1');
        res.json({ success: true, server: 'online', database: 'connected' });
    } catch (error) {
        res.status(503).json({ success: false, database: 'unavailable' });
    }
});

app.post('/api/profile', verifyAuth, async (req, res) => {
    try {
        const user = await getOrCreateProfile(req.user);
        res.json({ success: true, user: { username: user.username, email: user.email } });
    } catch (error) {
        sendError(res, error, 'Could not load your profile');
    }
});

function uploadToCloudinary(buffer, options) {
    return new Promise((resolve, reject) => {
        const stream = cloudinary.uploader.upload_stream(options, (error, result) => {
            if (error) return reject(error);
            resolve(result);
        });
        stream.end(buffer);
    });
}

// Upload: multipart/form-data with fields  image (file), title (required), description (optional)
app.post('/upload', uploadLimiter, verifyAuth, upload.single('image'), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'An image file is required.' });
    if (!looksLikeImage(req.file.buffer)) return res.status(400).json({ error: 'That file is not a valid image.' });

    const title = clean(req.body.title, 60);
    const description = clean(req.body.description, 300);
    if (!title) return res.status(400).json({ error: 'A title is required.' });

    let profile;
    try {
        profile = await getOrCreateProfile(req.user);
    } catch (error) {
        return sendError(res, error, 'Could not verify your profile');
    }

    // Tags: the username and the words of the title help search and organisation
    const words = title.toLowerCase().replace(/[^a-z0-9 ]/g, ' ').split(/\s+/).filter(w => w.length > 1).slice(0, 8);
    const tags = Array.from(new Set(['360pin', 'user_' + profile.username.toLowerCase(), ...words]));

    let image;
    try {
        image = await uploadToCloudinary(req.file.buffer, {
            folder: FOLDER,
            resource_type: 'image',
            tags,
            context: { title, description, publisher_name: profile.username },
            overwrite: false,
            unique_filename: true
        });
    } catch (error) {
        console.error('Cloudinary upload failed:', error && error.message);
        return res.status(502).json({ error: 'Could not upload the image. Please try again.' });
    }

    try {
        const saved = await pool.query(
            `INSERT INTO posts (firebase_uid, username, title, description, image_url, cloudinary_public_id, width, height, tags)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, title, description, username, image_url, width, height, tags, created_at`,
            [req.user.uid, profile.username, title, description, image.secure_url, image.public_id,
             image.width || null, image.height || null, tags]);

        const post = publicPost(saved.rows[0]);
        post.publicId = image.public_id;
        post.username = profile.username;
        res.status(201).json({ success: true, post });
    } catch (error) {
        console.error('Database insert failed:', error && error.message);
        try {
            await cloudinary.uploader.destroy(image.public_id, { resource_type: 'image' });
        } catch (cleanupError) {
            console.error('Could not clean up Cloudinary image', image.public_id, cleanupError && cleanupError.message);
        }
        res.status(500).json({ error: 'Could not save your pin. Please try again.' });
    }
});

// Delete: only the owner can delete, from any device, at any time
app.delete('/api/posts/:id', verifyAuth, async (req, res) => {
    if (!/^\d{1,18}$/.test(req.params.id)) return res.status(400).json({ error: 'Invalid post id.' });

    try {
        const found = await pool.query(
            'SELECT id, firebase_uid, cloudinary_public_id FROM posts WHERE id = $1', [req.params.id]);
        if (found.rowCount === 0) return res.status(404).json({ error: 'Pin not found.' });

        const post = found.rows[0];
        if (post.firebase_uid !== req.user.uid) {
            return res.status(403).json({ error: 'You can only delete your own pins.' });
        }

        try {
            const result = await cloudinary.uploader.destroy(post.cloudinary_public_id, {
                resource_type: 'image', invalidate: true
            });
            if (result.result !== 'ok' && result.result !== 'not found') {
                throw new Error('Unexpected Cloudinary result: ' + result.result);
            }
        } catch (error) {
            console.error('Cloudinary delete failed:', error && error.message);
            return res.status(502).json({ error: 'Could not delete the image. Please try again.' });
        }

        await pool.query('DELETE FROM posts WHERE id = $1 AND firebase_uid = $2', [post.id, req.user.uid]);
        res.json({ success: true });
    } catch (error) {
        sendError(res, error, 'Could not delete the pin');
    }
});

// Feed: newest first, cursor = id of the last post received
app.get('/images', async (req, res) => {
    const limit = clampInt(req.query.limit, 1, 30, 20);
    const cursor = /^\d{1,18}$/.test(String(req.query.cursor || '')) ? String(req.query.cursor) : null;

    try {
        const result = await pool.query(
            `SELECT id, title, description, username, image_url, width, height, tags, created_at
             FROM posts
             WHERE ($1::bigint IS NULL OR id < $1::bigint)
             ORDER BY id DESC
             LIMIT $2`,
            [cursor, limit + 1]);

        const hasMore = result.rows.length > limit;
        const page = result.rows.slice(0, limit);
        res.json({
            success: true,
            images: page.map(publicPost),
            nextCursor: hasMore ? String(page[page.length - 1].id) : null,
            hasMore
        });
    } catch (error) {
        sendError(res, error, 'Could not load the feed');
    }
});

// Search: every word must match the title, description, username or tags; cursor = offset
app.get('/api/search', async (req, res) => {
    const query = clean(req.query.q, 100).toLowerCase();
    const words = query.split(' ').filter(Boolean).slice(0, 5);
    if (words.length === 0) {
        return res.json({ success: true, results: [], nextCursor: null, hasMore: false });
    }

    const limit = clampInt(req.query.limit, 1, 30, 20);
    const offset = clampInt(req.query.cursor, 0, 100000, 0);

    const params = [];
    const conditions = words.map(word => {
        params.push('%' + word.replace(/[\\%_]/g, '\\$&') + '%');
        const n = params.length;
        return `(title ILIKE $${n} OR description ILIKE $${n} OR username ILIKE $${n} OR array_to_string(tags, ' ') ILIKE $${n})`;
    });
    params.push(limit + 1, offset);

    try {
        const result = await pool.query(
            `SELECT id, title, description, username, image_url, width, height, tags, created_at
             FROM posts
             WHERE ${conditions.join(' AND ')}
             ORDER BY created_at DESC, id DESC
             LIMIT $${params.length - 1} OFFSET $${params.length}`,
            params);

        const hasMore = result.rows.length > limit;
        const page = result.rows.slice(0, limit);
        res.json({
            success: true,
            results: page.map(publicPost),
            nextCursor: hasMore ? offset + limit : null,
            hasMore
        });
    } catch (error) {
        sendError(res, error, 'Could not complete the search');
    }
});

// -------------------------------------------------------------------- errors
app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        const message = error.code === 'LIMIT_FILE_SIZE' ? 'The image must be 10 MB or smaller.' : error.message;
        return res.status(400).json({ error: message });
    }
    if (error.message && error.message.startsWith('Only JPEG')) {
        return res.status(400).json({ error: error.message });
    }
    if (error.message === 'Origin not allowed') {
        return res.status(403).json({ error: 'This origin is not permitted.' });
    }
    console.error('Server error:', error.message);
    res.status(500).json({ error: 'Unexpected server error.' });
});

// --------------------------------------------------------------------- start
initializeDatabase()
    .then(() => app.listen(PORT, () => console.log('360Pin backend running on port ' + PORT)))
    .catch(error => {
        console.error('Database initialization failed:', error.message);
        process.exit(1);
    });

process.on('SIGTERM', async () => {
    await pool.end();
    process.exit(0);
});
