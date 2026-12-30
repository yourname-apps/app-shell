# Web

Empty, on purpose. The customer pages live in `workers/app` (`app.<domain>`) and the admin pages in
`workers/admin` (`admin.<domain>`). This folder is kept for a public website on the main domain, if an
app wants one here. It would hold no keys and never talk to the database directly.
