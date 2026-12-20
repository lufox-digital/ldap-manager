// internal/web/saved_searches.go
package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"
	bolt "go.etcd.io/bbolt"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	// savedSearchMax is how many searches one user keeps.
	savedSearchMax = 25
	// savedSearchNameMax is the longest name in characters.
	savedSearchNameMax = 64
	// savedSearchesPath is the route of the saved searches.
	savedSearchesPath = "/directory/searches"
)

// savedSearchBucketName is the top-level bucket. Like the pinned items, each
// user gets a nested bucket keyed by the SHA-256 of their DN (see
// userBucketKey), inside which the search name maps to a JSON record.
var savedSearchBucketName = []byte("directory_searches")

var (
	errSavedSearchLimit = errors.New("saved searches: limit reached")
	errSavedSearchName  = errors.New("saved searches: name outside the allowed length or with control characters")
)

// SavedSearch is one saved search of a user: a name for a text searched below
// a base. It holds no filter, only the text that the search escapes again
// whenever it runs.
type SavedSearch struct {
	Name    string    `json:"name"`
	Base    string    `json:"base"`
	Text    string    `json:"text"`
	Created time.Time `json:"created"`
}

// SavedSearchStore keeps the saved searches of each user in the bbolt file of
// the pinned items. The directory is never written.
type SavedSearchStore struct {
	db *bolt.DB
}

// NewSavedSearchStore ensures the bucket exists and returns a ready store.
func NewSavedSearchStore(db *bolt.DB) (*SavedSearchStore, error) {
	if db == nil {
		return nil, errors.New("saved searches: db is nil")
	}

	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(savedSearchBucketName)

		return err
	}); err != nil {
		return nil, fmt.Errorf("saved searches: init bucket: %w", err)
	}

	return &SavedSearchStore{db: db}, nil
}

// List returns the user's saved searches by name. A nil store lists none.
func (s *SavedSearchStore) List(userDN string) ([]SavedSearch, error) {
	if s == nil {
		return nil, nil
	}

	if userDN == "" {
		return nil, errors.New("saved searches: empty user DN")
	}

	var out []SavedSearch

	err := s.db.View(func(tx *bolt.Tx) error {
		sub := tx.Bucket(savedSearchBucketName).Bucket(userBucketKey(userDN))
		if sub == nil {
			return nil
		}

		return sub.ForEach(func(_, v []byte) error {
			var item SavedSearch
			if err := json.Unmarshal(v, &item); err != nil {
				return fmt.Errorf("saved searches: bad record: %w", err)
			}

			out = append(out, item)

			return nil
		})
	})

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})

	return out, err
}

// Save stores a search under its name, replacing the user's search of that
// name. A new name beyond savedSearchMax is refused.
func (s *SavedSearchStore) Save(userDN string, item SavedSearch) error {
	if s == nil {
		return errors.New("saved searches: store disabled")
	}

	if userDN == "" {
		return errors.New("saved searches: empty user DN")
	}

	item.Created = time.Now().UTC()

	raw, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("saved searches: encode: %w", err)
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		sub, err := tx.Bucket(savedSearchBucketName).CreateBucketIfNotExists(userBucketKey(userDN))
		if err != nil {
			return fmt.Errorf("saved searches: create user bucket: %w", err)
		}

		if sub.Get([]byte(item.Name)) == nil && sub.Stats().KeyN >= savedSearchMax {
			return errSavedSearchLimit
		}

		return sub.Put([]byte(item.Name), raw)
	})
}

// Delete removes a search. No error if it does not exist.
func (s *SavedSearchStore) Delete(userDN, name string) error {
	if s == nil {
		return errors.New("saved searches: store disabled")
	}

	if userDN == "" {
		return errors.New("saved searches: empty user DN")
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		sub := tx.Bucket(savedSearchBucketName).Bucket(userBucketKey(userDN))
		if sub == nil {
			return nil
		}

		return sub.Delete([]byte(name))
	})
}

// cleanSavedSearchName trims name and refuses what is not a short plain
// string.
func cleanSavedSearchName(name string) (string, error) {
	name = strings.TrimSpace(name)

	n := utf8.RuneCountInString(name)
	if !utf8.ValidString(name) || n < 1 || n > savedSearchNameMax {
		return "", errSavedSearchName
	}

	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errSavedSearchName
		}
	}

	return name, nil
}

// registerDirectorySavedSearches adds the routes of the saved searches to r.
// They read and write the app's own store, never the directory, so their auth
// is the session only.
func (a *App) registerDirectorySavedSearches(r fiber.Router, auth ...fiber.Handler) {
	for _, route := range []struct {
		method  string
		path    string
		handler fiber.Handler
	}{
		{fiber.MethodGet, savedSearchesPath, a.handleSavedSearchList},
		{fiber.MethodPost, savedSearchesPath, a.handleSavedSearchSave},
		{fiber.MethodPost, savedSearchesPath + "/delete", a.handleSavedSearchDelete},
	} {
		chain := append(toAny(auth), route.handler)
		r.Add([]string{route.method}, route.path, chain[0], chain[1:]...)
	}
}

// savedSearchesVM lists the user's saved searches for rendering.
func (a *App) savedSearchesVM(c fiber.Ctx, userDN string) (templates.DirectorySavedVM, error) {
	items, err := a.savedSearchStore.List(userDN)
	if err != nil {
		return templates.DirectorySavedVM{}, err
	}

	vm := templates.DirectorySavedVM{Max: savedSearchMax, CSRFToken: a.GetCSRFToken(c), NameMax: savedSearchNameMax}
	for _, item := range items {
		vm.Items = append(vm.Items, templates.DirectorySavedItem{Name: item.Name, Base: item.Base, Text: item.Text})
	}

	return vm, nil
}

// renderSavedSearches answers with the list fragment.
func (a *App) renderSavedSearches(c fiber.Ctx, userDN string) error {
	vm, err := a.savedSearchesVM(c, userDN)
	if err != nil {
		log.Error().Err(err).Msg("saved searches: list failed")

		return handle500(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectorySavedList(vm).Render(c.Context(), c.Response().BodyWriter())
}

// savedSearchesOff answers a request while the store is off (--pinned-path=none
// or an unwritable file).
func savedSearchesOff(c fiber.Ctx) error {
	return sendError(c, fiber.StatusServiceUnavailable, "Saved searches are off",
		"The store for saved searches is not available on this server.")
}

func (a *App) handleSavedSearchList(c fiber.Ctx) error {
	if a.savedSearchStore == nil {
		return savedSearchesOff(c)
	}

	userDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	return a.renderSavedSearches(c, userDN)
}

// handleSavedSearchSave saves the search of the form fields name, dn and q for
// the signed-in user and answers with the list.
func (a *App) handleSavedSearchSave(c fiber.Ctx) error {
	if a.savedSearchStore == nil {
		return savedSearchesOff(c)
	}

	userDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	name, nameErr := cleanSavedSearchName(c.FormValue("name"))
	base, baseErr := a.directoryDN(strings.Clone(c.FormValue("dn")))
	text, textErr := cleanDirectorySearchText(c.FormValue("q"))

	if err := errors.Join(nameErr, baseErr, textErr); err != nil {
		return sendError(c, fiber.StatusBadRequest, "Not a search to save",
			fmt.Sprintf("Give the search a name of up to %d characters, a base below the directory base and a text of %d to %d characters.",
				savedSearchNameMax, directorySearchMin, directorySearchMax))
	}

	err := a.savedSearchStore.Save(userDN, SavedSearch{Name: strings.Clone(name), Base: strings.Clone(base), Text: strings.Clone(text)})
	if errors.Is(err, errSavedSearchLimit) {
		return sendError(c, fiber.StatusConflict, "Too many saved searches",
			fmt.Sprintf("You can keep %d saved searches. Delete one to save another.", savedSearchMax))
	}

	if err != nil {
		log.Error().Err(err).Msg("saved searches: save failed")

		return handle500(c, err)
	}

	return a.renderSavedSearches(c, userDN)
}

// handleSavedSearchDelete deletes the signed-in user's search named by the
// form field name and answers with the list.
func (a *App) handleSavedSearchDelete(c fiber.Ctx) error {
	if a.savedSearchStore == nil {
		return savedSearchesOff(c)
	}

	userDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	name, err := cleanSavedSearchName(c.FormValue("name"))
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "Not a saved search", "The name is missing or not a name of a saved search.")
	}

	if err := a.savedSearchStore.Delete(userDN, name); err != nil {
		log.Error().Err(err).Msg("saved searches: delete failed")

		return handle500(c, err)
	}

	return a.renderSavedSearches(c, userDN)
}

// openSavedSearchStore opens the saved searches in the pins' bbolt file. It
// returns nil, which turns saved searches off, when there is no file or the
// bucket cannot be created.
func openSavedSearchStore(db *bolt.DB) *SavedSearchStore {
	if db == nil {
		return nil
	}

	store, err := NewSavedSearchStore(db)
	if err != nil {
		log.Warn().Err(err).Msg("failed to init the saved searches bucket; saved searches are off")

		return nil
	}

	return store
}
