// authority_test.go|management/internals/shared/db/authority_test.go|rev 2.0.0

package db

import (
	"context"
	"errors"
	"testing"

	"gorm.io/gorm"
)

func TestWriteAuthority(t *testing.T) {
	for _, deny := range []int{1, 2, 3} {
		conn := openTestConn(t)
		calls := 0
		effect := false
		denied := errors.New("revoked")
		ctx := WithWriteAuthority(t.Context(), func(context.Context, gorm.ConnPool) error {
			calls++
			if calls == deny {
				return denied
			}
			return nil
		})
		err := conn.RunInTx(ctx, func(tx *Tx) error {
			effect = true
			return conn.DB(tx).Create(&testRow{Name: "a"}).Error
		})
		if deny < 3 {
			if !errors.Is(err, denied) || calls != deny || effect != (deny == 2) || countRows(t, conn) != 0 {
				t.Fatal("write survived denial", deny)
			}
		} else if err != nil || calls != 2 || countRows(t, conn) != 1 {
			t.Fatal("write not committed", err)
		}
	}
}
