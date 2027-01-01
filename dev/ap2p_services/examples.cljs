(ns ap2p-services.examples
  "The examples of the README, offline: the pure helpers the three
  programs are built on, each with the value it produces. The suite holds
  the README to this list (every source line and its `;; =>` value).
    npx shadow-cljs compile examples && node target/examples.js"
  (:require [ap2p-services.common :as c]
            [ap2p-services.mailbox-auth :as auth]
            [ap2p-services.relay-config :as rc]
            [ap2p-services.signal-apps :as apps]
            [ap2p-services.signal-server :as server]))

(def shown
  "[source value] pairs: what the README shows, evaluated."
  [["(c/origin-allowed? [\"*.example.com\"] \"https://chat.example.com\")"
    (c/origin-allowed? ["*.example.com"] "https://chat.example.com")]
   ["(c/origin-allowed? [\"https://chat.example.com\"] \"\")"
    (c/origin-allowed? ["https://chat.example.com"] "")]
   ["(c/normalize-host \"Chat.Example.COM:443\")"
    (c/normalize-host "Chat.Example.COM:443")]
   ["(server/turn-username 1787000000 \"app-1\" \"deadbeef\")"
    (server/turn-username 1787000000 "app-1" "deadbeef")]
   ["(server/mailbox-token \"0123456789abcdef\" 1787000000 \"app-uuid\" \"deadbeef\" \"lobby\")"
    (server/mailbox-token "0123456789abcdef" 1787000000 "app-uuid" "deadbeef" "lobby")]
   ["(auth/parse-token \"1787000000:app-uuid:deadbeef:bG9iYnk.qmsWBAupi5ZO3RGvK4BgHkRuMlA=\" \"0123456789abcdef\")"
    (auth/parse-token "1787000000:app-uuid:deadbeef:bG9iYnk.qmsWBAupi5ZO3RGvK4BgHkRuMlA=" "0123456789abcdef")]
   ["(rc/peer-id-from-seed (apply str (repeat 32 \"aa\")))"
    (rc/peer-id-from-seed (apply str (repeat 32 "aa")))]
   ["(rc/announce-addrs [\"chat.p2p.example.com\" \"*.wild.example.com\"])"
    (rc/announce-addrs ["chat.p2p.example.com" "*.wild.example.com"])]
   ["(apps/messages-per-sec {:limits {:messages-per-sec 500}} {:messages-per-sec 120})"
    (apps/messages-per-sec {:limits {:messages-per-sec 500}} {:messages-per-sec 120})]
   ["(rc/max-active-hosts {} (* 4 1024 1024 1024))"
    (rc/max-active-hosts {} (* 4 1024 1024 1024))]])

(defn main
  "Prints every example with its value."
  [& _]
  (doseq [[source value] shown]
    (println source)
    (println ";; =>" (pr-str value))
    (println)))
