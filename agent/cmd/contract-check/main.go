package main

import (
	"encoding/json"
	"fmt"
	"hostsec/agent/internal/contract"
	"os"
)

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var cases []struct {
		Name  string          `json:"name"`
		Valid bool            `json:"valid"`
		Event json.RawMessage `json:"event"`
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		panic(err)
	}
	for _, c := range cases {
		err = contract.Validate(c.Event)
		if (err == nil) != c.Valid {
			fmt.Printf("%s expected %v got %v\n", c.Name, c.Valid, err)
			os.Exit(1)
		}
	}
	fmt.Printf("Go validated %d golden cases\n", len(cases))
}
