package main

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type DNSQuery struct {
	Name      string
	Timestamp time.Time
}

func CleanUpDNSMap(dnsMap map[uint16]DNSQuery, mu *sync.Mutex) {
	mu.Lock()
	for key, q := range dnsMap {
		if time.Since(q.Timestamp).Minutes() > 1 {
			delete(dnsMap, key)
			fmt.Println("Cleaning up ", q.Name)
		}
	}
	mu.Unlock()
}

func main() {
	handle, err := pcap.OpenLive("en0", 1600, true, pcap.BlockForever)
	if err != nil {
		panic(err)
	}
	defer handle.Close()

	err = handle.SetBPFFilter("udp and port 53")
	if err != nil {
		log.Fatal(err)
	}
	// Ethernet → IP → UDP → DNS
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	dnsMap := make(map[uint16]DNSQuery)
	var mu sync.Mutex

	go func(mu *sync.Mutex) {
		ticker := time.NewTicker(time.Second)
		for range ticker.C {
			CleanUpDNSMap(dnsMap, mu)
		}
	}(&mu)
	for packet := range packetSource.Packets() {
		dnsLayer := packet.Layer(layers.LayerTypeDNS)
		if dnsLayer == nil {
			continue
		}
		mu.Lock()
		dns := dnsLayer.(*layers.DNS)

		if !dns.QR {
			for _, q := range dns.Questions {
				fmt.Printf("Query %s %s\n", q.Name, q.Type)
				dnsMap[dns.ID] = DNSQuery{
					Name:      string(q.Name),
					Timestamp: packet.Metadata().Timestamp,
				}
			}
		} else {
			for _, a := range dns.Answers {
				query, ok := dnsMap[dns.ID]
				if !ok {
					log.Println("Could not find query for ", string(a.Name))
					continue
				}
				switch a.Type {
				case layers.DNSTypeA:
					// if we are here we got the query
					fmt.Printf("%s %s (%f)s\n", query.Name, a.IP, packet.Metadata().Timestamp.Sub(query.Timestamp).Seconds())
				case layers.DNSTypeCNAME:
					fmt.Printf("Cname Record %s %s (%f)s\n", query.Name, a.CNAME, packet.Metadata().Timestamp.Sub(query.Timestamp).Seconds())
				case layers.DNSTypeMX:
					fmt.Printf("MX Record %s %s (%f)s\n", query.Name, a.MX.Name, packet.Metadata().Timestamp.Sub(query.Timestamp).Seconds())
				case layers.DNSTypeTXT:
					fmt.Printf("TXT data for %s", query.Name)
					for _, txt := range a.TXTs {
						fmt.Printf("%s ", string(txt))
					}
					fmt.Printf(" %s", packet.Metadata().Timestamp.Sub(query.Timestamp))
					fmt.Println()
				default:
					fmt.Printf("Type and Name %s %s\n", a.Type, a.Name)
				}
			}
			delete(dnsMap, dns.ID)
		}
		mu.Unlock()
	}

}
