// SPDX-License-Identifier: MIT

// Package hivediff compares two offline snapshots of the same hive and lists
// every added, deleted and changed key and value.
//
// The walk runs over both trees at once and only keeps the current pair of
// keys in memory, so even a large SOFTWARE hive needs little more than the two
// file buffers. Key and value names are matched case-insensitively, as Windows
// does. Timestamps alone are not compared: a key whose LastWrite moved but
// whose content is equal is not a change.
package hivediff

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/hive"
)

// Kind is the type of a change.
type Kind string

// Change kinds. The strings are part of the JSON report contract.
const (
	KeyAdded     Kind = "key_added"
	KeyDeleted   Kind = "key_deleted"
	ValueAdded   Kind = "value_added"
	ValueDeleted Kind = "value_deleted"
	ValueChanged Kind = "value_changed"
)

// Value is a typed registry value payload.
type Value struct {
	Type uint32
	Data []byte
}

// Change is one difference between the snapshots.
type Change struct {
	Kind Kind
	// Key is the full key path including the mount, e.g. HKLM\SOFTWARE\Contoso.
	Key string
	// ValueName is set for value changes ("" is the default value).
	ValueName string
	Old, New  *Value
	// Nested is true when the change lies inside a key that was itself added
	// or deleted; the topmost key change already implies it.
	Nested bool
	// LastWrite is the key's timestamp in the newer snapshot (older one for deletions).
	LastWrite time.Time
	// Noise names the filter rule that matched, if any.
	Noise string
}

// IsValue reports whether the change concerns a value rather than a key.
func (c Change) IsValue() bool {
	return c.Kind == ValueAdded || c.Kind == ValueDeleted || c.Kind == ValueChanged
}

// Diff compares two hive snapshots mounted at mount (e.g. `HKLM\SOFTWARE`).
func Diff(before, after *hive.Hive, mount string) ([]Change, error) {
	d := &differ{gb: hive.NewGuard(), ga: hive.NewGuard()}
	if err := d.pair(before.Root(), after.Root(), mount, 0); err != nil {
		return nil, err
	}
	return d.out, nil
}

type differ struct {
	out    []Change
	gb, ga *hive.Guard
}

func fold(s string) string { return strings.ToUpper(s) }

func (d *differ) pair(b, a *hive.Key, path string, depth int) error {
	if err := d.gb.Enter(b, depth); err != nil {
		return fmt.Errorf("before: %w", err)
	}
	if err := d.ga.Enter(a, depth); err != nil {
		return fmt.Errorf("after: %w", err)
	}
	bv, err := sortedValues(b)
	if err != nil {
		return fmt.Errorf("before %s: %w", path, err)
	}
	av, err := sortedValues(a)
	if err != nil {
		return fmt.Errorf("after %s: %w", path, err)
	}
	i, j := 0, 0
	for i < len(bv) || j < len(av) {
		switch {
		case j == len(av) || (i < len(bv) && fold(bv[i].Name) < fold(av[j].Name)):
			d.out = append(d.out, Change{Kind: ValueDeleted, Key: path, ValueName: bv[i].Name,
				Old: val(bv[i]), LastWrite: a.LastWrite})
			i++
		case i == len(bv) || fold(av[j].Name) < fold(bv[i].Name):
			d.out = append(d.out, Change{Kind: ValueAdded, Key: path, ValueName: av[j].Name,
				New: val(av[j]), LastWrite: a.LastWrite})
			j++
		default:
			if bv[i].Type != av[j].Type || !bytes.Equal(bv[i].Data, av[j].Data) {
				d.out = append(d.out, Change{Kind: ValueChanged, Key: path, ValueName: av[j].Name,
					Old: val(bv[i]), New: val(av[j]), LastWrite: a.LastWrite})
			}
			i++
			j++
		}
	}

	bs, err := sortedSubkeys(b)
	if err != nil {
		return fmt.Errorf("before %s: %w", path, err)
	}
	as, err := sortedSubkeys(a)
	if err != nil {
		return fmt.Errorf("after %s: %w", path, err)
	}
	i, j = 0, 0
	for i < len(bs) || j < len(as) {
		switch {
		case j == len(as) || (i < len(bs) && fold(bs[i].Name) < fold(as[j].Name)):
			if err := d.whole(KeyDeleted, bs[i], join(path, bs[i].Name), false, depth+1); err != nil {
				return err
			}
			i++
		case i == len(bs) || fold(as[j].Name) < fold(bs[i].Name):
			if err := d.whole(KeyAdded, as[j], join(path, as[j].Name), false, depth+1); err != nil {
				return err
			}
			j++
		default:
			if err := d.pair(bs[i], as[j], join(path, as[j].Name), depth+1); err != nil {
				return err
			}
			i++
			j++
		}
	}
	return nil
}

// whole reports a key that exists on one side only, with all its content.
func (d *differ) whole(kind Kind, k *hive.Key, path string, nested bool, depth int) error {
	g := d.ga
	if kind == KeyDeleted {
		g = d.gb
	}
	if err := g.Enter(k, depth); err != nil {
		return err
	}
	d.out = append(d.out, Change{Kind: kind, Key: path, Nested: nested, LastWrite: k.LastWrite})
	vals, err := sortedValues(k)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, v := range vals {
		c := Change{Key: path, ValueName: v.Name, Nested: true, LastWrite: k.LastWrite}
		if kind == KeyAdded {
			c.Kind, c.New = ValueAdded, val(v)
		} else {
			c.Kind, c.Old = ValueDeleted, val(v)
		}
		d.out = append(d.out, c)
	}
	subs, err := sortedSubkeys(k)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, s := range subs {
		if err := d.whole(kind, s, join(path, s.Name), true, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func val(v hive.Value) *Value { return &Value{Type: v.Type, Data: v.Data} }

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + `\` + name
}

func sortedValues(k *hive.Key) ([]hive.Value, error) {
	v, err := k.Values()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(v, func(i, j int) bool { return fold(v[i].Name) < fold(v[j].Name) })
	return v, nil
}

func sortedSubkeys(k *hive.Key) ([]*hive.Key, error) {
	s, err := k.Subkeys()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(s, func(i, j int) bool { return fold(s[i].Name) < fold(s[j].Name) })
	return s, nil
}

// Summary counts the changes by kind, ignoring nested ones for keys.
type Summary struct {
	KeysAdded     int `json:"keys_added"`
	KeysDeleted   int `json:"keys_deleted"`
	ValuesAdded   int `json:"values_added"`
	ValuesDeleted int `json:"values_deleted"`
	ValuesChanged int `json:"values_changed"`
}

// Summarize counts changes. Keys and values inside added or deleted keys count too.
func Summarize(changes []Change) Summary {
	var s Summary
	for _, c := range changes {
		switch c.Kind {
		case KeyAdded:
			s.KeysAdded++
		case KeyDeleted:
			s.KeysDeleted++
		case ValueAdded:
			s.ValuesAdded++
		case ValueDeleted:
			s.ValuesDeleted++
		case ValueChanged:
			s.ValuesChanged++
		}
	}
	return s
}
