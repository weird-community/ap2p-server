(ns ap2p-services.server-main
  "Entry point of the unified ap2p-server community node.

  | flag      | default                          |
  |-----------|----------------------------------|
  | `-listen` | 0.0.0.0:9020 (or :$PORT)         |
  | `-config` | /etc/ap2p/ap2p.json              |
  | `-data`   | /var/lib/ap2p/data               |

  The config file is hot-reloaded on mtime/size change every 5 seconds
  and immediately on SIGHUP."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [ap2p-services.binding :as b]
            [ap2p-services.common :as c]
            [ap2p-services.server-config :as sc]
            [ap2p-services.unified-server :as unified]))

(def version "The program version." "0.1.0")

(defn default-listen
  "The default listen address under ENV (loopback unless explicitly overridden)."
  [env]
  (let [p (str/trim (str (or (get env "AP2P_LISTEN") "")))]
    (if (str/blank? p)
      (let [port (str/trim (str (or (get env "PORT") "")))]
        (str "127.0.0.1:" (if (str/blank? port) "9020" port)))
      p)))

(defn- truthy-flag? [v]
  (contains? #{"1" "true" "yes"} (str/lower-case (str/trim (str v)))))

(defn main
  "Starts the unified ap2p-server from CLI flags and environment."
  [& _]
  (try
    (let [env (b/env)
          flags (c/parse-flags {"listen" (default-listen env)
                                "config" (or (not-empty (str/trim (str (get env "AP2P_CONFIG")))) "/etc/ap2p/ap2p.json")
                                "data" (or (not-empty (str/trim (str (get env "AP2P_DATA")))) "/var/lib/ap2p/data")
                                "print-turn-secret" ""}
                               (b/argv))]
      (if (truthy-flag? (get flags "print-turn-secret"))
        (let [text (if (b/stat (get flags "config")) (b/read-text (get flags "config")) "{}")
              cfg (sc/parse text env)]
          (if (str/blank? (:secret cfg))
            (do (b/log! "ap2p-server: secret is required for -print-turn-secret")
                (b/exit! 2))
            (do (b/out! (sc/derive-turn-secret (:secret cfg)))
                (b/exit! 0))))
        (let [[host port] (c/split-host-port (get flags "listen"))
              data-dir (b/mkdirs! (get flags "data") 0700)
              node-ref (atom nil)
              reg (c/registry {:path (get flags "config")
                               :parse (fn [text] (sc/parse text env))
                               :empty sc/empty-config
                               :on-install (fn [cfg] (when-let [n @node-ref] ((:apply! n) cfg)))})
              node (unified/make-node data-dir reg)]
          (reset! node-ref node)
          (if (b/stat (get flags "config"))
            (c/start-registry! reg)
            (try
              (let [cfg (sc/parse "{}" env)]
                (when (seq (get-in cfg [:signal :apps]))
                  (c/install! reg cfg)
                  (b/log! "ap2p-server: synthesized default app from AP2P_HOST"))
                (c/watch! reg 5000))
              (catch :default e
                (b/log! "ap2p-server: config not loaded yet (" (ex-message e) ")")
                (c/watch! reg 5000))))
          (b/on-sighup! (fn []
                          (b/log! "received SIGHUP - reloading config")
                          (swap! reg assoc :stamp nil)
                          (c/poll! reg)))
          (-> (p/let [{:keys [port stop!]} (unified/start! node version host port)]
                (b/log! "ap2p-server" version "listening on" (str host ":" port)
                        "(config:" (get flags "config") "data:" (str data-dir ")"))
                (b/on-signals! (fn [sig]
                                 (b/log! "received" sig "- shutting down")
                                 (p/finally (stop!) #(b/exit! 0)))))
              (p/catch (fn [e]
                         (b/log! "ap2p-server failed to start:" (ex-message e))
                         (b/exit! 1)))))))
    (catch :default e
      (b/log! "ap2p-server:" (ex-message e))
      (b/exit! 2))))
