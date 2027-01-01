(ns ap2p-services.pin-auth
  "App-scoped pinning bearer tokens: `pin:<expiry>:<app id>:<nonce>.<sig>`
  where sig is the standard base64 of HMAC-SHA256 keyed with the isolated
  pin subkey over `\"ap2p-pin-token/v1|\" + message`. Domain-separated from
  mailbox tokens so neither token can authorize the other service. Pure."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]))

(def +token-domain+ "ap2p-pin-token/v1|")

(defn mint-token
  "Mints a pin bearer token for APP-ID expiring at EXPIRY (unix seconds).
   When SCOPE is given (\"rw\" or \"rwd\"), appends it as a 5th colon field;
   omitting SCOPE produces the legacy 4-part owner token (\"rwd\")."
  ([secret expiry app-id nonce-hex]
   (let [message (str "pin:" expiry ":" app-id ":" nonce-hex)]
     (str message "." (b/hmac-sha256-base64 secret (str +token-domain+ message)))))
  ([secret expiry app-id nonce-hex scope]
   (if (str/blank? scope)
     (mint-token secret expiry app-id nonce-hex)
     (let [message (str "pin:" expiry ":" app-id ":" nonce-hex ":" scope)]
       (str message "." (b/hmac-sha256-base64 secret (str +token-domain+ message)))))))

(defn parse-token
  "Splits and signature-checks TOKEN against SECRET (constant-time).
   Returns {:expiry n :app-id s :scope \"rw\"|\"rwd\"} or
   {:error :bad-token | :bad-signature}."
  [token secret]
  (let [token (str token)
        dot (str/last-index-of token ".")]
    (if (or (nil? dot) (<= dot 0) (= dot (dec (count token))))
      {:error :bad-token}
      (let [message (subs token 0 dot)
            signature (subs token (inc dot))
            expected (b/hmac-sha256-base64 secret (str +token-domain+ message))]
        (if-not (b/constant-time-equal? expected signature)
          {:error :bad-signature}
          (let [parts (str/split message #":" -1)
                nparts (count parts)]
            (if (or (not (#{4 5} nparts)) (not= "pin" (first parts)))
              {:error :bad-token}
              (let [[_ expiry app-id _ scope] parts
                    eff-scope (if (= 4 nparts) "rwd" scope)]
                (if (or (not (re-matches #"[0-9]+" expiry))
                        (not (#{"rw" "rwd"} eff-scope)))
                  {:error :bad-token}
                  {:expiry (js/parseInt expiry 10) :app-id app-id :scope eff-scope})))))))))

(defn verify-token
  "nil when TOKEN authorizes acting on pins of APP-ID at NOW-SEC (unix
   seconds), else :bad-token, :bad-signature, :expired, :wrong-app, or
   :insufficient-scope (when NEED-DELETE? is true and scope is not \"rwd\")."
  ([token secret app-id now-sec] (verify-token token secret app-id now-sec false))
  ([token secret app-id now-sec need-delete?]
   (let [{:keys [error expiry scope] :as claims} (parse-token token secret)]
     (cond
       error error
       (<= expiry now-sec) :expired
       (not= (:app-id claims) app-id) :wrong-app
       (and need-delete? (not= "rwd" scope)) :insufficient-scope
       :else nil))))

(defn bearer-token
  "Extracts Bearer token from Authorization header, or nil when absent."
  [header]
  (let [h (str header)]
    (when (and (>= (count h) 7) (= "bearer " (str/lower-case (subs h 0 7))))
      (let [t (str/trim (subs h 7))] (when-not (str/blank? t) t)))))
