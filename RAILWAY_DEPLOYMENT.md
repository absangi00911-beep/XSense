# Railway Deployment Guide

## Quick Start

### Step 1: Set Up Railway Account
1. Go to [railway.app](https://railway.app)
2. Sign up with GitHub (recommended)
3. Create a new project

### Step 2: Deploy from GitHub

1. In Railway dashboard, click **"Create a Project"**
2. Select **"Deploy from GitHub repo"**
3. Authorize Railway to access your GitHub
4. Select the `absangi00911-beep/XSense` repository
5. Click **Deploy**

Railway will automatically:
- Detect the `Dockerfile`
- Build the container
- Deploy your app

### Step 3: Configure Environment Variables

In Railway project dashboard, go to **Variables** and set:

#### Required API Keys:
```
SECRET_KEY=<generate-a-strong-random-key>
VIRUSTOTAL_API_KEY=your-api-key
ABUSEIPDB_API_KEY=your-api-key
PHISHTANK_API_KEY=your-api-key
FLASK_ENV=production
```

#### Optional (if using email alerts):
```
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password
```

#### Optional (if using SMS alerts):
```
TWILIO_ACCOUNT_SID=your-twilio-sid
TWILIO_AUTH_TOKEN=your-twilio-token
TWILIO_PHONE_NUMBER=+1234567890
```

### Step 4: Configure Database

XSense uses SQLite by default, which works on Railway but resets on restart.

**Recommended: Use PostgreSQL**

1. In Railway, click **+ Create** → **Database** → **PostgreSQL**
2. Railway auto-injects `DATABASE_URL` to your environment
3. Update your environment variable:
   ```
   SQLALCHEMY_DATABASE_URI=$DATABASE_URL
   ```

### Step 5: Configure File Uploads

Railway ephemeral storage means uploaded files are deleted when the app restarts.

**Options:**
1. **Use a persistent volume** (Railway paid feature)
2. **Use S3/cloud storage** (add to `config.py`)
3. **Accept temporary uploads** (files cleared on restart)

For now, files will upload to `/tmp` and persist until restart.

### Step 6: Access Your App

1. Go to Railway project dashboard
2. Click **Deployments** → your active deployment
3. Click the generated URL (e.g., `https://xsense-production.up.railway.app`)
4. Your app is live! 🚀

## Deployment Status

View logs and status:
- **Deployments tab**: See build/deploy history
- **Logs tab**: Real-time application logs
- **Metrics tab**: CPU, memory, requests

## Troubleshooting

### Build fails
Check **Build Logs** in Railway dashboard

### App crashes
1. Go to Railway **Logs**
2. Look for error messages
3. Check **Variables** are set correctly
4. Verify `requirements.txt` is complete

### Database not persisting
- Ensure `DATABASE_URL` is set for PostgreSQL
- Don't rely on SQLite for persistent data

### File uploads lost
- Use Railway persistent volumes or cloud storage
- See "Configure File Uploads" above

## Domain & SSL

1. Go to Railway project → **Settings**
2. Add custom domain under **Domain**
3. SSL certificate auto-provisioned

## Monitoring

Enable Railway integrations:
- **GitHub integration** for auto-deploy on push
- **Slack notifications** for deployment updates

## Cost Notes

- **Free tier**: $5/month credit
- **Database**: PostgreSQL extra cost
- **Always-on**: Scales to zero if no traffic (paid feature)

For production use, consider Railway paid plans or AWS/GCP alternatives.

## Next Steps

1. ✅ Push changes to GitHub
2. ✅ Connect Railway to repository
3. ✅ Set environment variables
4. ✅ Add PostgreSQL database
5. ✅ Test app at generated URL
6. ✅ Configure custom domain

---

For more info: [Railway Documentation](https://docs.railway.app)
