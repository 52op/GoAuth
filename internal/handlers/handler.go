package handlers

import (
	"crypto/rsa"
	"database/sql"
	"time"

	"goauth/internal/config"
)

type Handler struct {
	DB         *sql.DB
	Cfg        *config.Config
	CfgPath    string
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	TokenExp   time.Duration
}

func New(db *sql.DB, cfg *config.Config, cfgPath string, priv *rsa.PrivateKey, pub *rsa.PublicKey, exp time.Duration) *Handler {
	return &Handler{
		DB:         db,
		Cfg:        cfg,
		CfgPath:    cfgPath,
		PrivateKey: priv,
		PublicKey:  pub,
		TokenExp:   exp,
	}
}
