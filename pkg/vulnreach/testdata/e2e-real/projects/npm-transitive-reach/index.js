// Parses form bodies with express.urlencoded({ extended: true }): body-parser hands the body to
// qs.parse, the trigger of GHSA-hrpp-h998-j3pp. The app never requires qs itself.
const express = require('express');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.post('/profile', (req, res) => res.json(req.body));
app.listen(3000);
