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

You can download it to your server using the command
example(x64-x32):{wget https://github.com/am2gi/httpserverstub/releases/download/release/httpserverstub-x86_64.tar.gz}
{tar -xzvf httpserverstub-x86_64.tar.gz}
{./httpserverstub-x86_64}
