# httpserverstub
lightweight http stub server in C with a configuration file
IMPORTANT: THE 'www' FOLDER MUST HAVE PERMISSIONS SET TO 700, WHILE HTML FILES MUST HAVE PERMISSIONS SET TO 600.
If you run this as a superuser (root), you do so at your own risk; the author bears no responsibility whatsoever!

Setting	Default Value	Purpose
Port	8008	Server port
Client_timeout	5000	General client timeout in milliseconds
Bind_ip	127.0.0.1	Listening address
Server_name	httpserverstub	Name used in the HTTP 'Server' header
Max_clients	256	Maximum number of concurrent clients
Max_per_ip	16	Maximum number of connections from a single IP
Rate_per_minute	60	Connection limit per rolling minute
Terminal_logs	1	Terminal logging
Serve_html	0	Enable HTML serving
Html_dir	www	Directory for HTML files
Html_files	index.html	Comma-separated list of allowed files
When Serve_html is set to 0, the original behavior is maintained — the server returns a 403 Forbidden status for GET and HEAD requests.

When Serve_html is set to 1, HTML serving is enabled.

Download, unpack, and run the server (a default `server_http_config.888` file will be generated automatically on the first run):

example(x64-32):
```bash
wget https://github.com/am2gi/httpserverstub/releases/download/release/httpserverstub-x86_64.tar.gz
tar -xzvf httpserverstub-x86_64.tar.gz
./httpserverstub-x86_64
```
For 32-bit x86 systems, replace `x86_64` with `i686` in the commands above.
