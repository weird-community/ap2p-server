(ns key-case-cljs.core
  "The mechanism behind key-case translation at the boundary of a wrapped
surface: the kebab-cased keyword maps a ClojureScript library accepts and
returns on one side, the camelCase, snake_case or Capitalised spellings
of a JavaScript package, a wire protocol or a storage engine on the other.
This namespace holds every translation the sibling libraries share and
nothing that belongs to one of them: the single-key translations in each
direction (`kebab->camel`, `camel->kebab`, `camel-snake->kebab`,
`capital->kebab`, `snake->kebab`, `kebab->snake`, `strip-question-mark`),
the recursive key walker with passthrough subtrees (`transform-keys`), the
three whole-map walkers over it (`->camel-keys`, `->snake-keys`,
`->kebab-keys`), option normalisation and whitelisting (`normalize-opts`,
`check-opts!`) and the three ClojureScript/JavaScript boundary walkers
(`->js`, `->clj`, `->js-keyed`).

The library chooses nothing on the caller's behalf. Which keys are the
caller's own data (a JSON body, a schema, a header map) and must keep
their subtree untouched is the `passthrough` set the caller passes; which
error a bad option map raises is the `error-fn` the caller passes
(defaulting to this library's own `argument-error`). Values are never
touched by any key walker: a keyword value stays a keyword, a string stays
a string, a BigInt stays a BigInt.

Pure: no I/O, no promesa, no core.async, no npm dependency. The only
interop is the construction of plain JS objects and arrays in `->js` and
`->js-keyed` and their reading in `->clj`; everything else deals in
strings, keywords and maps. Every function is synchronous. The library's
own errors are `ex-info` values of type `:key-case-cljs/argument-error`
(data `:arg`, `:value`, plus `:op`, `:unknown` and `:allowed` for an
option whitelist failure), thrown synchronously."
  (:require [clojure.string :as str]))

;; ---------------------------------------------------------------------------
;; The library's own error
;; ---------------------------------------------------------------------------

(defn argument-error
  "An `ex-info` of type `:key-case-cljs/argument-error` with MESSAGE and
DATA (a map). The data is DATA merged with `{:type
:key-case-cljs/argument-error}`, so `:type` is always the library's own
keyword and every key of DATA is kept (`normalize-opts` passes `{:arg
:opts :value opts}`; `check-opts!` adds `:op`, and `:unknown` and
`:allowed` for an unknown option). Returns the error (does not throw).
This is the default `error-fn` of `normalize-opts` and `check-opts!`; a
consumer passes its own constructor of the same `(error-fn message
data)` signature to keep its own `:type` keyword."
  [message data]
  (ex-info message (merge data {:type :key-case-cljs/argument-error})))

;; ---------------------------------------------------------------------------
;; One key at a time
;; ---------------------------------------------------------------------------

(defn kebab->camel
  "A keyword to its camelCase name: the name is split on `-`, the head is
kept as written and every tail segment is capitalised (`:max-age` is
`\"maxAge\"`, `:per-message-deflate` is `\"perMessageDeflate\"`,
`:get-u-r-i` is `\"getURI\"`). The namespace is dropped
(`:lib/max-age` is `\"maxAge\"`). A single-word name is unchanged
(`:limit` is `\"limit\"`). A string passes through untouched (it is
taken to be an exact upstream name already); anything else is its
`str`. Returns a string."
  [k]
  (cond
    (keyword? k) (let [[head & tail] (str/split (name k) #"-")]
                   (apply str head (map str/capitalize tail)))
    (string? k) k
    :else (str k)))

(defn camel->kebab
  "A camelCase string or keyword to its kebab keyword, on the canonical
boundary: every place where a lower-case letter or a digit is followed
by an upper-case letter receives a dash, then the whole name is
lower-cased (`\"maxAge\"` is `:max-age`, `\"perMessageDeflate\"` is
`:per-message-deflate`, `\"l1Fee\"` is `:l1-fee`). A name that already
contains dashes or underscores is only lower-cased (`\"content-type\"` is
`:content-type`, `\"val_loss\"` is `:val_loss`); a leading capital
receives no dash (`\"Transfer\"` is `:transfer`); consecutive capitals
stay together (`\"getURI\"` is `:get-uri`). A namespaced keyword is
returned unchanged. Returns a keyword."
  [k]
  (if (and (keyword? k) (namespace k))
    k
    (-> (name k)
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        str/lower-case
        keyword)))

(defn camel-snake->kebab
  "Like `camel->kebab`, and every underscore becomes a dash before the
name is lower-cased: `\"checkpointNs\"` is `:checkpoint-ns`,
`\"tool_call_id\"` is `:tool-call-id`, `\"val_loss\"` is `:val-loss`.
For a surface that spells some names in camelCase and others in
snake_case. A namespaced keyword is returned unchanged. Returns a
keyword."
  [k]
  (if (and (keyword? k) (namespace k))
    k
    (-> (name k)
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        (str/replace "_" "-")
        str/lower-case
        keyword)))

(defn capital->kebab
  "A camelCase string or keyword to its kebab keyword, splitting at EVERY
upper-case letter: each capital becomes a dash and its lower-case letter,
then one leading dash is removed (`\"blockNumber\"` is `:block-number`,
`\"getURI\"` is `:get-u-r-i`, `\"Transfer\"` is `:transfer`, `\"_from\"`
is `:_from`, `\"l1Fee\"` is `:l1-fee`). `kebab->camel` of the result
gives back every camelCase identifier that does not start with a capital
(`:get-u-r-i` is `\"getURI\"` again), which the canonical `camel->kebab`
does not do for runs of capitals. A namespaced keyword is returned
unchanged. Returns a keyword."
  [k]
  (if (and (keyword? k) (namespace k))
    k
    (keyword (-> (name k)
                 (str/replace #"([A-Z])" (fn [[_ c]] (str "-" (str/lower-case c))))
                 (str/replace #"^-" "")))))

(defn snake->kebab
  "A snake_case string or keyword to its kebab keyword: every underscore
becomes a dash (`\"tool_call_id\"` is `:tool-call-id`, `:tool_calls` is
`:tool-calls`). Nothing is lower-cased. A namespaced keyword is returned
unchanged. Returns a keyword."
  [k]
  (if (and (keyword? k) (namespace k))
    k
    (keyword (str/replace (name k) "_" "-"))))

(defn kebab->snake
  "A keyword or symbol to its snake_case name: every dash of the name
becomes an underscore (`:tool-call-id` is `\"tool_call_id\"`,
`'user-name` is `\"user_name\"`); the namespace is dropped (`:users/id`
is `\"id\"`). A string passes through untouched (it is taken to be an
exact wire name already); anything else is its `str`. Returns a
string."
  [k]
  (cond
    (keyword? k) (str/replace (name k) "-" "_")
    (symbol? k) (str/replace (name k) "-" "_")
    (string? k) k
    :else (str k)))

(defn strip-question-mark
  "A keyword without its trailing `?`: `:case-sensitive?` is
`:case-sensitive`, and the namespace is kept (`:lib/a?` is `:lib/a`). A
keyword without a trailing `?` and anything that is not a keyword are
returned unchanged."
  [k]
  (if (keyword? k)
    (keyword (namespace k) (str/replace (name k) #"\?$" ""))
    k))

;; ---------------------------------------------------------------------------
;; Whole maps
;; ---------------------------------------------------------------------------

(defn transform-keys
  "X with F applied to every map key, recursively: maps inside vectors,
lists and other sequentials are walked too, and a map's concrete type is
kept (`(into (empty x) ...)`, so a sorted map stays sorted; a list is
rebuilt by `conj` and therefore comes back reversed). A key that is a
member of PASSTHROUGH (a set; `#{}` in the two-argument arity) is itself
still transformed, but its value is kept exactly as it is: the subtree
under it is never walked. Values are never touched. A scalar X is
returned as it is (`3` is `3`). Returns a value of the same shape as X."
  ([f x] (transform-keys f #{} x))
  ([f passthrough x]
   (cond
     (map? x) (into (empty x)
                    (map (fn [[k v]]
                           (if (contains? passthrough k)
                             [(f k) v]
                             [(f k) (transform-keys f passthrough v)])))
                    x)
     (sequential? x) (into (empty x) (map #(transform-keys f passthrough %)) x)
     :else x)))

(defn ->camel-keys
  "A kebab keyword option map as a string-keyed camelCase map for a
camelCase surface: nil in is nil out; every TOP-LEVEL entry whose value is
nil is dropped (a nested map keeps its nil values); then every key at
every level is `kebab->camel`, except that a key in PASSTHROUGH (a set;
`#{}` in the one-argument arity) keeps its subtree untouched. Values are
never touched (`:lax` stays `:lax`). The result is still a ClojureScript
map; `->js` or `->js-keyed` turns it into a JS object. Returns a map or
nil."
  ([opts] (->camel-keys opts #{}))
  ([opts passthrough]
   (when (some? opts)
     (transform-keys kebab->camel passthrough
                     (into {} (remove (comp nil? val)) opts)))))

(defn- strip-nils
  "V with every nil-valued map entry removed at EVERY level, maps inside
sequentials included; the concrete map and sequential types are kept."
  [v]
  (cond
    (map? v) (into (empty v) (comp (remove (comp nil? val))
                                   (map (fn [[k v]] [k (strip-nils v)])))
                   v)
    (sequential? v) (into (empty v) (map strip-nils) v)
    :else v))

(defn ->snake-keys
  "A kebab keyword map as a string-keyed snake_case map for a snake_case
wire: nil in is nil out; every nil-valued entry is dropped at EVERY map
level (nested maps and maps inside sequentials included, and the
subtrees under PASSTHROUGH keys too, since the drop runs before the key
walk); then every key at every level is `kebab->snake`, except that a key
in PASSTHROUGH (a set; `#{}` in the one-argument arity) keeps its
subtree's keys untouched. Values are never touched. Returns a map or
nil."
  ([x] (->snake-keys x #{}))
  ([x passthrough]
   (when (some? x)
     (transform-keys kebab->snake passthrough (strip-nils x)))))

(defn ->kebab-keys
  "X with every camelCase string or keyword key (as `js->clj` yields them)
translated to a kebab keyword by `camel->kebab`, at every level; values
are never touched; a key in PASSTHROUGH (a set; `#{}` in the
one-argument arity) keeps its subtree untouched. Nothing is dropped:
nil values stay. `(transform-keys camel->kebab passthrough x)`."
  ([x] (transform-keys camel->kebab x))
  ([passthrough x] (transform-keys camel->kebab passthrough x)))

;; ---------------------------------------------------------------------------
;; Option maps
;; ---------------------------------------------------------------------------

(defn normalize-opts
  "An option map with the `?` suffix removed from every TOP-LEVEL keyword
key (`strip-question-mark`) and every TOP-LEVEL nil-valued entry
dropped; nested maps are left as they are. nil is `{}`. Anything else
that is not a map throws `(error-fn message data)` with the message
`options must be a map, got <pr-str opts>` and the data `{:arg :opts
:value opts}`; ERROR-FN defaults to this library's `argument-error` and a
consumer passes its own constructor to raise its own `:type`. Returns a
map."
  ([opts] (normalize-opts opts argument-error))
  ([opts error-fn]
   (when-not (or (nil? opts) (map? opts))
     (throw (error-fn (str "options must be a map, got " (pr-str opts))
                      {:arg :opts :value opts})))
   (into {}
         (keep (fn [[k v]] (when (some? v) [(strip-question-mark k) v])))
         opts)))

(defn check-opts!
  "OPTS (an option map, already normalised) checked against ALLOWED (the
set of option keys OP accepts). When OPTS is not a map, throws `(error-fn
message data)` with the message `<name op>: options must be a map` and
the data `{:arg :opts :value opts :op op}`. When OPTS has keys outside
ALLOWED, throws with the message `<name op>: unknown option(s) <pr-str
(vec unknown)>; allowed: <pr-str (vec (sort allowed))>` and the data
`{:arg :opts :unknown (set unknown) :allowed allowed :op op}`, where the
unknown keys are listed in the map's own order. ERROR-FN defaults to
this library's `argument-error`; a consumer passes its own constructor
to raise its own `:type`. Returns OPTS unchanged."
  ([op allowed opts] (check-opts! op allowed opts argument-error))
  ([op allowed opts error-fn]
   (when-not (map? opts)
     (throw (error-fn (str (name op) ": options must be a map")
                      {:arg :opts :value opts :op op})))
   (let [unknown (remove allowed (keys opts))]
     (when (seq unknown)
       (throw (error-fn (str (name op) ": unknown option(s) " (pr-str (vec unknown))
                             "; allowed: " (pr-str (vec (sort allowed))))
                        {:arg :opts :unknown (set unknown) :allowed allowed :op op}))))
   opts))

;; ---------------------------------------------------------------------------
;; The JavaScript boundary
;; ---------------------------------------------------------------------------

(defn- set-own!
  "Sets `k` on the plain object `o` as an own enumerable data property.
A \"__proto__\" key is defined, not assigned: assignment would run the
prototype setter and replace the object's prototype."
  [o k v]
  (if (= "__proto__" k)
    (js/Object.defineProperty o k #js {:value v :enumerable true :writable true :configurable true})
    (unchecked-set o k v))
  o)

(defn ->js
  "X as a JavaScript value for a wire or a package, keys spelled as they
are: nil is nil; a keyword is its name; a map is a plain JS object whose
keys are the keyword's name or the `str` of any other key, in the map's
own order (an array-map keeps insertion order), with every nil-valued
entry dropped at every level, and every key an own data property (a
\"__proto__\" key is an ordinary entry and never changes the object's
prototype); a sequential is a JS array; a set is the
array of its vector; anything else passes through UNTOUCHED, including
numbers, strings, booleans, BigInt, Uint8Array and Buffer, functions and
plain JS objects. Keys are NOT re-cased: run `->camel-keys` or
`->snake-keys` first when the surface needs it."
  [x]
  (cond
    (nil? x) nil
    (keyword? x) (name x)
    (map? x) (let [o (js-obj)]
               (doseq [[k v] x
                       :when (some? v)]
                 (set-own! o (if (keyword? k) (name k) (str k)) (->js v)))
               o)
    (sequential? x) (let [a (array)]
                      (doseq [v x] (.push a (->js v)))
                      a)
    (set? x) (->js (vec x))
    :else x))

(defn ->clj
  "A JavaScript value as ClojureScript data with keyword keys:
`(js->clj x :keywordize-keys true)`. Plain objects become maps whose
keys are keywords spelled exactly as the object's keys were; arrays
become vectors; everything else passes through as `js->clj` leaves it.
Keys are NOT re-cased: run `->kebab-keys` on the result when the surface
needs it."
  [x]
  (js->clj x :keywordize-keys true))

(defn ->js-keyed
  "V as a JavaScript value for JSON serialisation, keys stringified and
nothing dropped: a map is a plain JS object whose keys are the keyword's
name or the `str` of any other key, in the map's own order, every entry
kept (a nil value becomes `null` in the JSON) as an own data property (a
\"__proto__\" key never changes the object's prototype); a sequential is a JS array
(`to-array`); a keyword is its name; anything else passes through
untouched. The difference from `->js`: nil values are kept here, which
is what `JSON.stringify` of a document with explicit nulls needs."
  [v]
  (cond
    (map? v) (let [o (js-obj)]
               (doseq [[k x] v] (set-own! o (if (keyword? k) (name k) (str k)) (->js-keyed x)))
               o)
    (sequential? v) (to-array (map ->js-keyed v))
    (keyword? v) (name v)
    :else v))
