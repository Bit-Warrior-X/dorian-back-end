package store

import "database/sql"

// wafUpdateAffected treats MySQL/MariaDB no-op UPDATEs as success.
// Without clientFoundRows, RowsAffected is 0 when the row matched but no
// column values changed — Protect quick-tuning hits that path constantly.
func wafUpdateAffected(result sql.Result, rowExists func() (bool, error)) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}
	ok, err := rowExists()
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}
