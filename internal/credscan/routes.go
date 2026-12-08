// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/jrsamsanchez/vigil/internal/server"
)

// Routes returns the login API, for server.Server.Extra (which requires a
// signed-in user for each). inUse says whether a scan uses a login, so it
// cannot be deleted. No route ever answers with a secret.
//
//	GET    /api/credentials       the logins, without secrets
//	POST   /api/credentials       add (no id) or change a login (Input)
//	DELETE /api/credentials/{id}  remove a login not in use
func (v *Vault) Routes(inUse func(id string) bool) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"GET /api/credentials": func(w http.ResponseWriter, r *http.Request) {
			server.WriteJSON(w, v.List())
		},
		"POST /api/credentials": func(w http.ResponseWriter, r *http.Request) {
			var in Input
			if !server.ReadJSON(w, r, &in) {
				return
			}
			info, err := v.Save(in, server.User(r))
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			slog.Info("credential saved", "user", server.User(r), "id", info.ID, "name", info.Name,
				"kind", info.Kind, "username", info.Username, "auth", info.Auth, "new_id", in.ID == "",
				"secret_changed", in.PrivateKey != "" || in.Password != "",
				"passphrase_changed", in.Passphrase != "" || in.ClearPassphrase)
			server.WriteJSON(w, info)
		},
		"DELETE /api/credentials/{id}": func(w http.ResponseWriter, r *http.Request) {
			info, err := v.Delete(r.PathValue("id"), inUse)
			if err != nil {
				writeVaultErr(w, err)
				return
			}
			slog.Info("credential removed", "user", server.User(r), "id", info.ID, "name", info.Name,
				"kind", info.Kind, "username", info.Username)
			server.WriteJSON(w, map[string]string{"removed": info.ID})
		},
	}
}

func writeVaultErr(w http.ResponseWriter, err error) {
	var in *InputError
	switch {
	case errors.As(err, &in):
		server.WriteErr(w, http.StatusBadRequest, in.Msg)
	case errors.Is(err, ErrNotFound):
		server.WriteErr(w, http.StatusNotFound, "no such login; reload the page")
	case errors.Is(err, ErrInUse):
		server.WriteErr(w, http.StatusConflict, err.Error())
	default:
		slog.Error("saving the logins failed", "err", err)
		server.WriteErr(w, http.StatusInternalServerError, "the logins could not be saved; see the server log")
	}
}
