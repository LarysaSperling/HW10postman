import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

let users = [
  {
    id: 1,
    username: "admin",
    email: "admin@mail.com",
    password: bcrypt.hashSync("admin123", 10),
    role: "admin",
  },
  {
    id: 2,
    username: "user",
    email: "user@mail.com",
    password: bcrypt.hashSync("user123", 10),
    role: "user",
  },
];

function authenticateJWT(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "Token is missing" });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "Invalid token format" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(403).json({ message: "Invalid or expired token" });
  }
}

function authorizeRole(requiredRole) {
  return (req, res, next) => {
    if (req.user.role !== requiredRole) {
      return res.status(403).json({
        message: "Access denied. Admins only.",
      });
    }

    next();
  };
}

app.post("/register", async (req, res) => {
  const { username, email, password, role } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({
      message: "Username, email and password are required",
    });
  }

  const existingUser = users.find((user) => user.email === email);

  if (existingUser) {
    return res.status(409).json({
      message: "Email already exists",
    });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: users.length + 1,
    username,
    email,
    password: hashedPassword,
    role: role || "user",
  };

  users.push(newUser);

  res.status(201).json({
    message: "User registered successfully",
    user: {
      id: newUser.id,
      username: newUser.username,
      email: newUser.email,
      role: newUser.role,
    },
  });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = users.find((user) => user.email === email);

  if (!user) {
    return res.status(404).json({
      message: "User not found",
    });
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);

  if (!isPasswordValid) {
    return res.status(401).json({
      message: "Invalid password",
    });
  }

  const token = jwt.sign(
    {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
    },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login successful",
    token,
  });
});

app.get("/me", authenticateJWT, (req, res) => {
  res.json({
    message: "Current user data",
    user: req.user,
  });
});

app.put("/update-email", authenticateJWT, (req, res) => {
  const { newEmail } = req.body;

  if (!newEmail) {
    return res.status(400).json({
      message: "New email is required",
    });
  }

  const user = users.find((user) => user.id === req.user.id);

  if (!user) {
    return res.status(404).json({
      message: "User not found",
    });
  }

  user.email = newEmail;

  res.json({
    message: "Email updated successfully",
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
    },
  });
});

app.delete("/delete-account", authenticateJWT, (req, res) => {
  const user = users.find((user) => user.id === req.user.id);

  if (!user) {
    return res.status(404).json({
      message: "User not found",
    });
  }

  users = users.filter((user) => user.id !== req.user.id);

  res.json({
    message: "Account deleted successfully",
  });
});

app.put("/update-role", authenticateJWT, authorizeRole("admin"), (req, res) => {
  const { userId, newRole } = req.body;

  if (!userId || !newRole) {
    return res.status(400).json({
      message: "User ID and new role are required",
    });
  }

  const user = users.find((user) => user.id === Number(userId));

  if (!user) {
    return res.status(404).json({
      message: "User not found",
    });
  }

  user.role = newRole;

  res.json({
    message: "Role updated successfully",
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
    },
  });
});

app.post("/refresh-token", authenticateJWT, (req, res) => {
  const newToken = jwt.sign(
    {
      id: req.user.id,
      username: req.user.username,
      email: req.user.email,
      role: req.user.role,
    },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Token refreshed successfully",
    token: newToken,
  });
});


app.get("/users", (req, res) => {
  const safeUsers = users.map((user) => ({
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
  }));

  res.json(safeUsers);
});

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});