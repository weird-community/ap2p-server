(ns ap2p-services.mailbox-auth
  "Mailbox bearer tokens: `<expiry>:<app id>:<nonce>:<base64url room>.<sig>`
  where sig is the standard base64 of HMAC-SHA256 keyed with the isolated
  mailbox subkey over `\"ap2p-mailbox-token/v1|\" + message`. The room
  rides base64url-encoded because room ids are opaque strings that may
  contain the `:` separator; an empty room segment is an app-scoped token,
  valid in every room of its app. Pure."
  (:require [clojure.string :as str]
            [ap2p-services.binding :as b]))

(def +token-domain+ "ap2p-mailbox-token/v1|")

(defn parse-token
  "Splits and signature-checks TOKEN against SECRET (constant-time).
   Returns {:expiry n :app-id s :room s (\"\" for app-scoped)} or
   {:error :bad-token | :bad-signature}. Expiry, app and room are checked
   by `verify-token`."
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
          (let [parts (str/split message #":" -1)]
            (if (not= 4 (count parts))
              {:error :bad-token}
              (let [[expiry app-id _ room64] parts
                    room (if (= "" room64) "" (b/base64url-raw-decode room64))]
                (if (or (not (re-matches #"[+-]?[0-9]+" expiry)) (nil? room))
                  {:error :bad-token}
                  {:expiry (js/parseInt expiry 10) :app-id app-id :room room})))))))))

(defn verify-token
  "nil when TOKEN authorizes acting on ROOM of APP-ID at NOW-SEC (unix
   seconds), else the refusal keyword :bad-token, :bad-signature,
   :expired, :wrong-app or :wrong-room."
  [token secret app-id wanted-room now-sec]
  (let [{:keys [error expiry] :as claims} (parse-token token secret)]
    (cond
      error error
      (<= expiry now-sec) :expired
      (not= (:app-id claims) app-id) :wrong-app
      (and (not= "" (:room claims)) (not= (:room claims) wanted-room)) :wrong-room
      :else nil)))

(defn bearer-token
  "The token of the Authorization header value HEADER (`Bearer <t>`, the
   scheme in any case), trimmed; nil when absent."
  [header]
  (let [h (str header)]
    (when (and (>= (count h) 7) (= "bearer " (str/lower-case (subs h 0 7))))
      (let [t (str/trim (subs h 7))] (when-not (str/blank? t) t)))))
