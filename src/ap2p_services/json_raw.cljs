(ns ap2p-services.json-raw
  "Raw JSON values: the fields relayed verbatim (signaling payloads, offers
  and answers) are forwarded as the exact JSON text the sender wrote,
  compacted, never decoded and re-encoded, so no number loses precision
  and no value changes shape on the way through. Pure."
  (:require [clojure.string :as str]))

(defn- ws? [c] (or (= c " ") (= c "\t") (= c "\n") (= c "\r")))

(defn- skip-ws [text i]
  (loop [i i] (if (and (< i (count text)) (ws? (nth text i))) (recur (inc i)) i)))

(defn- string-end
  "The index just past the JSON string starting at I (a `\"`)."
  [text i]
  (loop [j (inc i)]
    (let [c (nth text j)]
      (cond (= c "\\") (recur (+ j 2))
            (= c "\"") (inc j)
            :else (recur (inc j))))))

(defn value-end
  "The index just past the JSON value starting at I of the valid JSON TEXT."
  [text i]
  (let [c (nth text i)]
    (cond
      (= c "\"") (string-end text i)
      (or (= c "{") (= c "["))
      (loop [j (inc i) depth 1]
        (let [d (nth text j)]
          (cond (= d "\"") (recur (string-end text j) depth)
                (or (= d "{") (= d "[")) (recur (inc j) (inc depth))
                (or (= d "}") (= d "]")) (if (= 1 depth) (inc j) (recur (inc j) (dec depth)))
                :else (recur (inc j) depth))))
      :else
      (loop [j i]
        (if (and (< j (count text)) (not (contains? #{"," "}" "]" " " "\t" "\n" "\r"} (nth text j))))
          (recur (inc j))
          j)))))

(defn compact
  "The JSON text RAW without insignificant whitespace."
  [raw]
  (let [n (count raw)]
    (loop [i 0 out (transient [])]
      (if (>= i n)
        (apply str (persistent! out))
        (let [c (nth raw i)]
          (cond
            (= c "\"") (let [e (string-end raw i)] (recur e (conj! out (subs raw i e))))
            (ws? c) (recur (inc i) out)
            :else (recur (inc i) (conj! out c))))))))

(defn object-fields
  "The top-level fields of TEXT, which must be valid JSON (check with a
   parser first): a vector of [key raw-value-text] in document order, the
   keys decoded, the values compacted. Nil when TEXT is not an object."
  [text]
  (let [i (skip-ws text 0)]
    (when (and (< i (count text)) (= "{" (nth text i)))
      (loop [i (skip-ws text (inc i)) fields []]
        (if (= "}" (nth text i))
          fields
          (let [ke (string-end text i)
                k (.parse js/JSON (subs text i ke))
                vs (skip-ws text (inc (skip-ws text ke)))
                ve (value-end text vs)
                fields (conj fields [k (compact (subs text vs ve))])
                j (skip-ws text ve)]
            (if (= "," (nth text j))
              (recur (skip-ws text (inc j)) fields)
              fields)))))))

(defn array-elements
  "The elements of the valid JSON array text RAW as raw texts (compacted),
   or nil when RAW is not an array."
  [raw]
  (let [text (str raw)
        i (skip-ws text 0)]
    (when (and (< i (count text)) (= "[" (nth text i)))
      (loop [i (skip-ws text (inc i)) out []]
        (if (= "]" (nth text i))
          out
          (let [e (value-end text i)
                out (conj out (compact (subs text i e)))
                j (skip-ws text e)]
            (if (= "," (nth text j))
              (recur (skip-ws text (inc j)) out)
              out)))))))

(defn field
  "The raw (compacted) text of the LAST top-level field K of the object
   FIELDS (from `object-fields`), or nil when absent."
  [fields k]
  (some (fn [[fk v]] (when (= fk k) v)) (rseq (vec fields))))

(defn quote-string
  "The JSON string literal of S."
  [s]
  (.stringify js/JSON (str s)))

(defn render-object
  "The JSON object text of ENTRIES, a sequence of [key raw-value-text]
   (nil raw values skipped)."
  [entries]
  (str "{" (str/join "," (keep (fn [[k raw]] (when (some? raw) (str (quote-string k) ":" raw))) entries)) "}"))

(defn raw-or-null
  "RAW, or the text `null` when RAW is nil or blank."
  [raw]
  (if (str/blank? raw) "null" raw))
