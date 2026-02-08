const express = require("express")
const userModel = require("../models/user.model")
const jwt = require("jsonwebtoken")
const authRouter = express.Router()
const crypto = require("crypto")

/**
 * /api/auth/register
 */

authRouter.post('/register', async(req, res) => {
    const {email,name,password} = req.body

    const isuserAlreadyExists = await userModel.findOne({ email })

    if(isuserAlreadyExists){
        return res.status(409).json({
            message: "user already exists with this email"
        })
    }

    const hash = crypto.createHash("md5").update(password).digest("hex")

    const user = await userModel.create({
        email, password: hash, name
    })

    const token = jwt.sign(
        {
            id: user._id,
            email: user.email
        },
        process.env.JWT_SECRET
    )
    res.cookie("jwt_token", token)

    res.status(201).json({
        message:"user registered",
        user,
        token
    })
}
)


/**
 * /api/auth/protected
 */
authRouter.post("/protected", (req, res) => {
    console.log(req.cookies)

    res.status(200).json({
        message: "This is a protected route"
    })
})

/**
 * /api/auth/login
 */

/**
 * jab koi api pe request jata h toh usse = controller bolte h.
 */

authRouter.post("/login", async(req,res) => {

    const { email, password } = req.body

    const user = await userModel.findOne({ email })

    if(!user){
        return res.status(404).json({
            message: "User not found with this email address"
        })
    }

    const isPasswordMatched = user.password === crypto.createHash("md5").update(password).digest("hex")

    if(!isPasswordMatched) {
        return res.status(401).json({
            message: "Invalid password"
        })
    }

    const token = jwt.sign({
        id: user._id,
    }, process.env.JWT_SECRET)

    res.cookie("jwt_token", token)

    res.status(200).json({
        message:"user logged in",
        user,
    })

})

module.exports = authRouter