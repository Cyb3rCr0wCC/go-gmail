### Go-Gmail
Golang Gin framework implementation for Gmail (Google) OAuth 2.0 authentication and JWT (JSON Web Token) issuance. Uses Goth and Gorilla Sessions.

#### How to run

1. First register new project in [Google cloud console ](https://console.cloud.google.com). Click to New project or use existing project

2. Enabled gmail library in your project. 
   - Click to search bar and search for `Library`. 
   - Search for gmail library then enable it.

3. Download credentials as `credentials.json` via **Credentials->Download**

4. Run your the code `go run main.go`
5. Go to http://localhost:8080/auth/google/login -> this will redirect you to google auth page to select your google account if it is exist. Then redirect back to your server.
6. Server will response with user email and jwt token.
