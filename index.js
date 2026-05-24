const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const crypto = require("crypto");
const { generateToken04 } = require("./zegoServerAssistant");

dotenv.config();


const app = express();
app.use(cors());

const appID = Number( process.env.ZEGOCLOUD_APP_ID);
const serverSecret =  process.env.ZEGOCLOUD_SERVER_SECRET;

app.get(`/api/token`,(req , res)=>{
    const {roomId}=req.query;

    if(!roomId) return res.status(400).json({error:"roomId required !"});

     if(!appID || !serverSecret || serverSecret.length !==32) return res.status(500).json({error:"Invalid Credentials !"});

     const userID = crypto.randomBytes(8).toString("hex");

     const token = generateToken04(appID, userID, serverSecret, 3600, "");
     res.json({token, userID});
});



const PORT = process.env.PORT  || 5000;

app.listen(PORT,() =>{
    console.log(`Server is listening on PORT : ${PORT}`);
});