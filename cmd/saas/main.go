package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"os"
)

type widget struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

func main() {
	key := os.Getenv("SAAS_API_KEY")
	if key == "" {
		log.Fatal("saas: SAAS_API_KEY is required")
	}
	http.HandleFunc("GET /v1/widgets", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "invalid api key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string][]widget{"widgets": {{ID: 1, Name: "sprocket"}, {ID: 2, Name: "flange"}}})
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
