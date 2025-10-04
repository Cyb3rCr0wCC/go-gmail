package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"
	"github.com/markbates/goth/providers/google"
)

// --- Configuration Structs (Corrected for Nested JSON) ---

type AuthFile struct {
	Installed InstalledConfig `json:"installed"`
}

type InstalledConfig struct {
	ClientID                string   `json:"client_id"`
	ProjectID               string   `json:"project_id"`
	AuthURI                 string   `json:"auth_uri"`
	TokenURI                string   `json:"token_uri"`
	AuthProviderX509CertURL string   `json:"auth_provider_x509_cert_url"`
	ClientSecret            string   `json:"client_secret"`
	RedirectURIs            []string `json:"redirect_uris"` // Must be []string
}

// --- Configuration Loading ---

func InitEnv() *AuthFile {
	const filename = "credentials.json"
	file, err := os.Open(filename)
	if err != nil {
		log.Fatalf("Error opening file %s: %v", filename, err)
	}
	defer file.Close()

	var config AuthFile
	decoder := json.NewDecoder(file)
	err = decoder.Decode(&config)
	if err != nil {
		log.Fatalf("Error decoding JSON from %s: %v", filename, err)
	}
	return &config
}

func Init(config *AuthFile) {
	goth.UseProviders(
		google.New(
			config.Installed.ClientID,
			config.Installed.ClientSecret,
			config.Installed.RedirectURIs[0],
			"email",
			"profile",
		),
	)
}

// --- Authentication Handlers ---

func Login(c *gin.Context) {
	providerName := c.Param("provider")

	// Create a modified request object to ensure Gothic finds the provider
	req := c.Request.WithContext(c.Request.Context())
	q := req.URL.Query()
	q.Add("provider", providerName)
	req.URL.RawQuery = q.Encode()

	gothic.BeginAuthHandler(c.Writer, req)
}

func Callback(c *gin.Context) {
	providerName := c.Param("provider")

	req := c.Request.WithContext(c.Request.Context())
	q := req.URL.Query()
	q.Add("provider", providerName)
	req.URL.RawQuery = q.Encode()

	// Complete the authentication flow and retrieve user data
	user, err := gothic.CompleteUserAuth(c.Writer, req)
	if err != nil {
		log.Printf("[ERROR]: Failed to complete auth: %s", err)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "Authentication failed",
		})
		return
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"email": user.Email,
		"sub":   user.UserID, // Use UserID as subject
	})

	secretKey := os.Getenv("JWT_SECRET")
	if secretKey == "" {
		log.Print("WARNING: Using default development JWT secret key.")
		secretKey = "a-very-secure-default-key-for-now-change-me"
	}

	tokenString, err := token.SignedString([]byte(secretKey))
	if err != nil {
		log.Printf("[ERROR]: Failed to sign token: %s", err)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to generate token",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"token": tokenString,
		"email": user.Email,
	})
}

// --- Main Function ---

func main() {

	const sessionSecret = "this-is-a-long-and-secure-secret-key-for-sessions"
	maxAge := 86400 * 30 // 30 days
	isProd := false
	store := sessions.NewCookieStore([]byte(sessionSecret))
	store.MaxAge(maxAge)
	store.Options.Path = "/"
	store.Options.HttpOnly = true // HttpOnly should always be enabled
	store.Options.Secure = isProd
	gothic.Store = store
	gothic.Store = store
	// --------------------------------------------

	r := gin.Default()

	// 1. Load configuration from file
	config := InitEnv()

	// 2. Initialize Goth providers
	Init(config)

	// 3. Setup routes
	r.GET("/auth/:provider/login", Login)
	r.GET("/auth/:provider/callback", Callback)

	log.Println("Starting server on :8080. Navigate to /auth/google/login")
	r.Run(":8080")
}
