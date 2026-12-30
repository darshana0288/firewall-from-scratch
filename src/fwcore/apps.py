"""Well-known apps and the names of their servers. Used to recognize an app, and to block one."""

APPS = {
    "YouTube": "youtube.com googlevideo.com ytimg.com youtu.be youtubei.googleapis.com", "Netflix": "netflix.com nflxvideo.net nflximg.net nflxso.net nflxext.com",
    "Facebook": "facebook.com fbcdn.net fb.com facebook.net messenger.com", "Instagram": "instagram.com cdninstagram.com", "WhatsApp": "whatsapp.com whatsapp.net",
    "TikTok": "tiktok.com tiktokcdn.com tiktokv.com tiktokcdn-us.com ttwstatic.com byteoversea.com ibytedtos.com", "X": "x.com twitter.com twimg.com", "Reddit": "reddit.com redd.it redditmedia.com redditstatic.com",
    "Spotify": "spotify.com scdn.co spotifycdn.com", "Twitch": "twitch.tv ttvnw.net jtvnw.net", "Disney+": "disneyplus.com dssott.com disney-plus.net bamgrid.com", "Prime Video": "primevideo.com aiv-cdn.net pv-cdn.net",
    "Zoom": "zoom.us zoom.com", "Microsoft Teams": "teams.microsoft.com skype.com teams.live.com", "Windows Update": "windowsupdate.com update.microsoft.com delivery.mp.microsoft.com",
    "Microsoft 365": "office.com office365.com office.net outlook.com onedrive.com sharepoint.com live.com microsoftonline.com", "Steam": "steampowered.com steamcontent.com steamstatic.com steamserver.net steamcommunity.com",
    "Xbox": "xboxlive.com xbox.com", "PlayStation": "playstation.com playstation.net sonyentertainmentnetwork.com", "Discord": "discord.com discord.gg discordapp.com discordapp.net discord.media",
    "Apple": "apple.com icloud.com mzstatic.com aaplimg.com icloud-content.com cdn-apple.com", "Gmail and Google": "google.com gstatic.com googleusercontent.com googleapis.com gvt1.com gvt2.com",
    "Amazon": "amazon.com media-amazon.com ssl-images-amazon.com", "Dropbox": "dropbox.com dropboxusercontent.com", "ChatGPT": "chatgpt.com openai.com oaiusercontent.com", "Claude": "claude.ai anthropic.com",
    "Telegram": "telegram.org t.me", "Snapchat": "snapchat.com sc-cdn.net", "GitHub": "github.com githubusercontent.com githubassets.com",
}
# These names lead to servers that also answer for other services of the same company, so an interruption there would hit more than the app.
SHARED = {"youtube.com", "ytimg.com", "youtu.be", "youtubei.googleapis.com"}
APP_OF = {domain: app for app, domains in APPS.items() for domain in domains.split()}
