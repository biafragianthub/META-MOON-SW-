const DEFAULT_ORIGIN = 'https://metamoonsw.pages.dev';
const FALLBACK_SUPABASE_URL = 'https://cxrbbqezytzimgcqqlgx.supabase.co';
const FALLBACK_SUPABASE_ANON_KEY = 'sb_publishable_2U58XTOThwMtYT681g47oA_AFiFqIXC';

const CRAWLER_UA_RE = /(facebookexternalhit|Facebot|WhatsApp|TelegramBot|Twitterbot|LinkedInBot|Slackbot|Discordbot|Pinterest|Embedly|SkypeUriPreview|Googlebot|bingbot|Applebot|vkShare|Qwantify|redditbot|iframely|meta-externalagent|MetaInspector)/i;

const SECTION_META = {
  home: {
    badge: 'META-MOON-SW',
    title: 'Sign Up & Join the META-MOONIEVERSE Social World',
    description: 'Explore the META-MOON-SW social universe. Sign up and join the META-MOONIEVERSE — connect, create, share and earn.',
    image: '/og-metamoon.jpg',
    canonicalPath: '/',
    robots: 'index, follow'
  },
  feed: {
    badge: 'HOME FEED',
    title: 'Home Feed · META-MOON-SW',
    description: 'A lively, photo-first social feed with multi-photo walls, Moonie reactions, and community updates.',
    image: '/og-feed.jpg',
    canonicalPath: '/feed',
    robots: 'index, follow'
  },
  reels: {
    badge: 'REELS STUDIO',
    title: 'Reels · META-MOON-SW',
    description: 'Full-screen creator moments — watch and publish vertical Reels with studio effects, music, and AI voiceovers.',
    image: '/og-reel.jpg',
    canonicalPath: '/reels',
    robots: 'index, follow'
  },
  stories: {
    badge: '24H STORIES',
    title: 'Stories · META-MOON-SW',
    description: 'Fast, expressive, tap-through 24-hour photo and video updates with instant reactions and Story Archive.',
    image: '/og-story.jpg',
    canonicalPath: '/stories',
    robots: 'index, follow'
  },
  profile: {
    badge: 'CREATOR PROFILES',
    title: 'Creator Profiles · META-MOON-SW',
    description: 'Personal walls, verified Moonie badges, creator galleries, followers, and Pro Creator analytics.',
    image: '/og-profile.jpg',
    canonicalPath: '/profile',
    robots: 'index, follow'
  },
  marketplace: {
    badge: 'GLOBAL TRADE',
    title: 'Global Trade Marketplace · META-MOON-SW',
    description: 'Buy and sell across Africa and the world with EJemma escrow buyer protection.',
    image: '/og-market.jpg',
    canonicalPath: '/marketplace',
    robots: 'index, follow'
  },
  groups: {
    badge: 'COMMUNITIES',
    title: 'Groups & Communities · META-MOON-SW',
    description: 'Public and private MoonieVerse groups, Birthday Month circles, and creator communities.',
    image: '/og-group.jpg',
    canonicalPath: '/groups',
    robots: 'index, follow'
  },
  messenger: {
    badge: 'E2EE MESSENGER',
    title: 'Messenger · META-MOON-SW',
    description: 'End-to-end encrypted real-time conversations, voice notes, photos, and live rooms.',
    image: '/og-messenger.jpg',
    canonicalPath: '/messenger',
    robots: 'index, follow'
  },
  jobs: {
    badge: 'VERIFIED JOBS',
    title: 'Verified Jobs Board · META-MOON-SW',
    description: 'Zero upfront-fee creative, tech, and global remote opportunities backed by EJemma escrow.',
    image: '/og-job.jpg',
    canonicalPath: '/jobs',
    robots: 'index, follow'
  },
  ai: {
    badge: 'MOONIE ASSISTANT',
    title: 'META-MOON AI · Smart Creator Assistant',
    description: 'Generate ready-to-publish posts, three distinct captions, Story ideas, replies, and trade copy.',
    image: '/og-ai.jpg',
    canonicalPath: '/ai',
    robots: 'index, follow'
  },
  notifications: {
    badge: 'ACTIVITY & ALERTS',
    title: 'Notifications · META-MOON-SW',
    description: 'Real-time Moonie reactions, friend requests, Story replies, and Marketplace updates.',
    image: '/og-notifications.jpg',
    canonicalPath: '/notifications',
    robots: 'index, follow'
  },
  wallet: {
    badge: 'INTERNAL ACCOUNTING UNIT',
    title: 'EJemma Wallet & Exchange · META-MOON-SW',
    description: 'Track creator earnings, FX reference converter (1 EJ = US$1.00 internal unit), and Exchange Bank.',
    image: '/og-wallet.jpg',
    canonicalPath: '/wallet',
    robots: 'index, follow'
  },
  live: {
    badge: 'LIVE & VIDEO',
    title: 'Live & Video Studio · META-MOON-SW',
    description: 'Launch live creator broadcasts and real-time video sessions across the MoonieVerse.',
    image: '/og-live.jpg',
    canonicalPath: '/live',
    robots: 'index, follow'
  },
  advertise: {
    badge: 'SPONSORED ADS',
    title: 'Advertise with META-MOON-SW',
    description: 'Launch native Feed, Stories, and Reels Sponsored campaigns across Africa and the global Moon community.',
    image: '/og-system.jpg',
    canonicalPath: '/advertise',
    robots: 'index, follow'
  }
};

function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isProtectedEdgePath(pathname) {
  const lower = String(pathname || '').toLowerCase();
  if (!lower || lower === '/') return false;
  if (lower.endsWith('.zip')) return true;
  if (
    lower.startsWith('/private-exports/') ||
    lower.startsWith('/src/server/') ||
    lower.startsWith('/data/') ||
    lower.startsWith('/android/') ||
    lower.startsWith('/ios/')
  ) {
    return true;
  }
  const exact = [
    '/meta-moon-sw-deployment.zip',
    '/meta-moon-sw-complete-project.zip',
    '/meta-moon-sw-updated.html',
    '/meta-moon-sw.html',
    '/supabase_migration.sql',
    '/server.ts',
    '/capacitor.config.ts',
    '/mobile-build-guide.md',
    '/package.json',
    '/package-lock.json'
  ];
  return exact.includes(lower);
}

function isStaticOrAssetPath(pathname) {
  if (!pathname || pathname === '/') return false;
  if (pathname.startsWith('/api/') || pathname.startsWith('/auth/') || pathname.startsWith('/assets/') || pathname.startsWith('/og/') || pathname.startsWith('/design-references/') || pathname.startsWith('/functions/')) {
    return true;
  }
  return /\.(?:js|mjs|css|map|png|jpe?g|webp|gif|svg|ico|woff2?|ttf|webmanifest|txt|json|xml|apk)$/i.test(pathname);
}

function isValidPublicImageUrl(url) {
  const s = String(url || '').trim();
  if (!s) return false;
  if (s.startsWith('data:') || s.startsWith('blob:') || s.startsWith('idb-media://')) return false;
  if (s === '/pwa-192x192.png' || s === '/apple-touch-icon.png' || s === '/og-metamoon.png' || s === '/og-metamoon.jpg' || s === '/og-system.jpg') return false;
  return /^https?:\/\//i.test(s) || s.startsWith('/');
}

function toAbsoluteUrl(url, origin) {
  const s = String(url || '').trim();
  if (!s) return `${origin}/og-system.jpg`;
  if (/^https?:\/\//i.test(s)) return s;
  return `${origin}${s.startsWith('/') ? s : '/' + s}`;
}

function truncateText(text, max = 165) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  return clean.slice(0, max - 1).trimEnd() + '…';
}

function getSupabaseConfig(env) {
  const url = String(env?.SUPABASE_URL || env?.VITE_SUPABASE_URL || FALLBACK_SUPABASE_URL).replace(/\/+$/, '');
  const key = String(env?.SUPABASE_ANON_KEY || env?.VITE_SUPABASE_ANON_KEY || env?.SUPABASE_KEY || FALLBACK_SUPABASE_ANON_KEY).trim();
  return { url, key };
}

async function fetchSupabaseJson(env, pathAndQuery) {
  const { url, key } = getSupabaseConfig(env);
  if (!url || !key) return null;
  try {
    const res = await fetch(`${url}/rest/v1/${pathAndQuery}`, {
      headers: {
        apikey: key,
        Authorization: `Bearer ${key}`,
        Accept: 'application/json'
      }
    });
    if (!res.ok) return null;
    const data = await res.json();
    return Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

function detectRoute(url) {
  const pathname = url.pathname || '/';
  const qs = url.searchParams;

  if (qs.get('u') || qs.get('profile')) {
    return { kind: 'profile', id: (qs.get('u') || qs.get('profile') || '').trim() };
  }
  if (qs.get('post')) return { kind: 'post', id: qs.get('post').trim() };
  if (qs.get('reel')) return { kind: 'reel', id: qs.get('reel').trim() };
  if (qs.get('story')) return { kind: 'story', id: qs.get('story').trim() };
  if (qs.get('group')) return { kind: 'group', id: qs.get('group').trim() };
  if (qs.get('page')) return { kind: 'page', id: qs.get('page').trim() };

  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/' || clean === '/home') return { kind: 'section', key: 'home' };
  if (clean === '/signup' || clean === '/login') return { kind: 'section', key: 'home', canonicalPath: clean };
  if (clean === '/feed' || clean === '/home-feed' || clean === '/posts') return { kind: 'section', key: 'feed' };
  if (clean === '/reels') return { kind: 'section', key: 'reels' };
  if (clean === '/stories') return { kind: 'section', key: 'stories' };
  if (clean === '/profiles' || clean === '/profile' || clean === '/creator') return { kind: 'section', key: 'profile' };
  if (clean === '/marketplace' || clean === '/market' || clean === '/trade' || clean === '/shop') return { kind: 'section', key: 'marketplace' };
  if (clean === '/groups' || clean === '/communities') return { kind: 'section', key: 'groups' };
  if (clean === '/messenger' || clean === '/messages' || clean === '/chat') return { kind: 'section', key: 'messenger' };
  if (clean === '/jobs' || clean === '/careers') return { kind: 'section', key: 'jobs' };
  if (clean === '/ai' || clean === '/ai-command' || clean === '/meta-moon-ai') return { kind: 'section', key: 'ai' };
  if (clean === '/notifications' || clean === '/alerts') return { kind: 'section', key: 'notifications' };
  if (clean === '/wallet' || clean === '/ejemma' || clean === '/earnings' || clean === '/exchange') return { kind: 'section', key: 'wallet' };
  if (clean === '/live' || clean === '/video' || clean === '/studio') return { kind: 'section', key: 'live' };
  if (clean === '/advertise') return { kind: 'section', key: 'advertise' };

  let m;
  if ((m = clean.match(/^\/invite\/([^/]+)$/))) return { kind: 'invite', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/u\/([^/]+)$/))) return { kind: 'profile', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/@([^/]+)$/))) return { kind: 'profile_handle', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/post\/([^/]+)$/))) return { kind: 'post', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/reel\/([^/]+)$/))) return { kind: 'reel', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/story\/([^/]+)$/))) return { kind: 'story', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/market\/([^/]+)$/))) return { kind: 'market', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/job\/([^/]+)$/))) return { kind: 'job', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/group\/([^/]+)$/))) return { kind: 'group', id: decodeURIComponent(m[1]) };
  if ((m = clean.match(/^\/page\/([^/]+)$/))) return { kind: 'page', id: decodeURIComponent(m[1]) };

  return { kind: 'section', key: 'home', canonicalPath: clean };
}

async function resolveDynamicPreview(route, env, origin) {
  if (route.kind === 'section') {
    const base = SECTION_META[route.key] || SECTION_META.home;
    const cPath = route.canonicalPath || base.canonicalPath;
    return {
      ...base,
      canonicalUrl: `${origin}${cPath}`,
      imageUrl: toAbsoluteUrl(base.image, origin),
      ogType: 'website'
    };
  }

  if (route.kind === 'invite') {
    const code = route.id.toUpperCase();
    return {
      title: `You're Invited · Sign Up & Join the META-MOONIEVERSE Social World`,
      description: `Use invite code ${code} to register on META-MOON-SW — connect, create, share and earn.`,
      canonicalUrl: `${origin}/invite/${encodeURIComponent(route.id)}`,
      imageUrl: toAbsoluteUrl('/og-metamoon.jpg', origin),
      robots: 'index, follow',
      ogType: 'website'
    };
  }

  if (route.kind === 'profile' || route.kind === 'profile_handle') {
    const filter = route.kind === 'profile_handle'
      ? `username=ilike.${encodeURIComponent(route.id)}`
      : `id=eq.${encodeURIComponent(route.id)}`;
    const rows = await fetchSupabaseJson(env, `profiles?${filter}&select=id,first_name,last_name,username,avatar_url,bio,category,lives_in&limit=1`);
    const p = rows?.[0];
    if (!p) {
      return {
        ...SECTION_META.profile,
        canonicalUrl: `${origin}${route.kind === 'profile_handle' ? '/@' + encodeURIComponent(route.id) : '/u/' + encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-profile.jpg', origin),
        ogType: 'profile'
      };
    }
    const fullName = [p.first_name, p.last_name].filter(Boolean).join(' ').trim() || (p.username ? `@${p.username}` : 'Creator');
    const avatar = isValidPublicImageUrl(p.avatar_url) ? toAbsoluteUrl(p.avatar_url, origin) : toAbsoluteUrl('/og-profile.jpg', origin);
    const canonicalPath = p.username ? `/u/${encodeURIComponent(p.id)}` : `/u/${encodeURIComponent(p.id)}`;
    return {
      title: `${fullName} · META-MOON-SW Creator`,
      description: truncateText(p.bio || `${fullName} (${p.category || 'Digital Creator'}${p.lives_in ? ' · ' + p.lives_in : ''}) on META-MOON-SW.`),
      canonicalUrl: `${origin}${canonicalPath}`,
      imageUrl: avatar,
      robots: 'index, follow',
      ogType: 'profile'
    };
  }

  if (route.kind === 'post') {
    const rows = await fetchSupabaseJson(env, `posts?id=eq.${encodeURIComponent(route.id)}&select=id,user_id,caption,created_at,post_photos(photo_url,position)&limit=1`);
    const post = rows?.[0];
    let cleanCaption = String(post?.caption || '');
    let meta = {};
    const tokMatch = /\n?⟦MM:([A-Za-z0-9+/=]+)⟧\s*$/.exec(cleanCaption);
    if (tokMatch) {
      cleanCaption = cleanCaption.slice(0, tokMatch.index);
      try { meta = JSON.parse(atob(tokMatch[1])); } catch {}
    }
    cleanCaption = cleanCaption.replace(/\[MM_META:[\s\S]*$/g, '').trim();
    const priv = String(meta?.pr || 'Public');
    if (!post || (priv !== 'Public' && priv !== 'public')) {
      return {
        title: 'Private Post · META-MOON-SW',
        description: 'Sign up or log in to META-MOON-SW to view this shared post.',
        canonicalUrl: `${origin}/post/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-system.jpg', origin),
        robots: 'noindex, nofollow',
        ogType: 'article'
      };
    }
    let authorName = meta?.pgn ? String(meta.pgn) : 'META-MOON Creator';
    let authorAvatar = meta?.pga ? String(meta.pga) : '';
    if (post.user_id && !meta?.pgn) {
      const aRows = await fetchSupabaseJson(env, `profiles?id=eq.${encodeURIComponent(post.user_id)}&select=first_name,last_name,username,avatar_url&limit=1`);
      if (aRows?.[0]) {
        authorName = [aRows[0].first_name, aRows[0].last_name].filter(Boolean).join(' ').trim() || aRows[0].username || authorName;
        authorAvatar = aRows[0].avatar_url || '';
      }
    }
    const sortedPhotos = Array.isArray(post.post_photos)
      ? [...post.post_photos].sort((a, b) => Number(a?.position || 0) - Number(b?.position || 0))
      : [];
    const metaPhotos = Array.isArray(meta?.phs) ? meta.phs : [];
    const candidateMedia = [
      sortedPhotos[0]?.photo_url,
      metaPhotos[0],
      authorAvatar
    ].find(isValidPublicImageUrl);
    return {
      title: `${authorName} on META-MOON-SW`,
      description: truncateText(cleanCaption || `View this public post by ${authorName} on META-MOON-SW.`),
      canonicalUrl: `${origin}/post/${encodeURIComponent(route.id)}`,
      imageUrl: candidateMedia ? toAbsoluteUrl(candidateMedia, origin) : toAbsoluteUrl('/og-feed.jpg', origin),
      robots: 'index, follow',
      ogType: 'article'
    };
  }

  if (route.kind === 'reel') {
    const rows = await fetchSupabaseJson(env, `moon_reels?id=eq.${encodeURIComponent(route.id)}&select=id,user_id,media_url,media_type,caption,created_at&limit=1`);
    const reel = rows?.[0];
    if (!reel) {
      return {
        ...SECTION_META.reels,
        canonicalUrl: `${origin}/reel/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-reel.jpg', origin),
        ogType: 'video.other'
      };
    }
    let authorName = 'META-MOON Creator';
    if (reel.user_id) {
      const aRows = await fetchSupabaseJson(env, `profiles?id=eq.${encodeURIComponent(reel.user_id)}&select=first_name,last_name,username&limit=1`);
      if (aRows?.[0]) {
        authorName = [aRows[0].first_name, aRows[0].last_name].filter(Boolean).join(' ').trim() || aRows[0].username || authorName;
      }
    }
    const coverCandidate = [
      reel.media_type === 'photo' ? reel.media_url : ''
    ].find(isValidPublicImageUrl);
    return {
      title: `${authorName} · Reel on META-MOON-SW`,
      description: truncateText(reel.caption || `Watch this Reel by ${authorName} on META-MOON-SW.`),
      canonicalUrl: `${origin}/reel/${encodeURIComponent(route.id)}`,
      imageUrl: coverCandidate ? toAbsoluteUrl(coverCandidate, origin) : toAbsoluteUrl('/og-reel.jpg', origin),
      robots: 'index, follow',
      ogType: 'video.other'
    };
  }

  if (route.kind === 'story') {
    const rows = await fetchSupabaseJson(env, `moon_stories?id=eq.${encodeURIComponent(route.id)}&select=id,user_id,media_url,media_type,caption,expires_at&limit=1`);
    const story = rows?.[0];
    const expired = story?.expires_at ? Date.parse(story.expires_at) <= Date.now() : false;
    if (!story || expired) {
      return {
        title: 'Story Unavailable · META-MOON-SW',
        description: 'This 24-hour Story has expired or is private. Sign up or log in to explore live Stories on META-MOON-SW.',
        canonicalUrl: `${origin}/story/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-story.jpg', origin),
        robots: 'noindex, nofollow',
        ogType: 'website'
      };
    }
    let authorName = 'META-MOON Creator';
    if (story.user_id) {
      const aRows = await fetchSupabaseJson(env, `profiles?id=eq.${encodeURIComponent(story.user_id)}&select=first_name,last_name,username&limit=1`);
      if (aRows?.[0]) {
        authorName = [aRows[0].first_name, aRows[0].last_name].filter(Boolean).join(' ').trim() || aRows[0].username || authorName;
      }
    }
    const coverCandidate = [
      story.media_type !== 'video' ? story.media_url : ''
    ].find(isValidPublicImageUrl);
    return {
      title: `${authorName}'s Story · META-MOON-SW`,
      description: truncateText(story.caption || `View ${authorName}'s active Story on META-MOON-SW.`),
      canonicalUrl: `${origin}/story/${encodeURIComponent(route.id)}`,
      imageUrl: coverCandidate ? toAbsoluteUrl(coverCandidate, origin) : toAbsoluteUrl('/og-story.jpg', origin),
      robots: 'index, follow',
      ogType: 'article'
    };
  }

  if (route.kind === 'market') {
    const rows = await fetchSupabaseJson(env, `market_products?id=eq.${encodeURIComponent(route.id)}&select=id,user_id,title,price,image_url,created_at&limit=1`);
    const item = rows?.[0];
    if (!item) {
      return {
        ...SECTION_META.marketplace,
        canonicalUrl: `${origin}/market/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-market.jpg', origin),
        ogType: 'product'
      };
    }
    const priceNum = Number(item.price || item.ejemma_price || 0);
    const priceLabel = priceNum ? ` · ${priceNum.toFixed(2)} EJ ($${priceNum.toFixed(2)} USD)` : '';
    return {
      title: `${item.title}${priceLabel} · META-MOON Trade`,
      description: truncateText(item.description || 'Escrow-protected Global Trade listing on META-MOON-SW.'),
      canonicalUrl: `${origin}/market/${encodeURIComponent(route.id)}`,
      imageUrl: isValidPublicImageUrl(item.image_url) ? toAbsoluteUrl(item.image_url, origin) : toAbsoluteUrl('/og-market.jpg', origin),
      robots: 'index, follow',
      ogType: 'product'
    };
  }

  if (route.kind === 'job') {
    const rows = await fetchSupabaseJson(env, `jobs?id=eq.${encodeURIComponent(route.id)}&select=id,title,company,location,ejemma_salary,salary_period,description,status&limit=1`);
    const job = rows?.[0];
    if (!job || job.status === 'removed') {
      return {
        ...SECTION_META.jobs,
        canonicalUrl: `${origin}/job/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-job.jpg', origin),
        ogType: 'website'
      };
    }
    const pay = job.ejemma_salary ? ` · ${Number(job.ejemma_salary)} EJ/${job.salary_period || 'month'}` : '';
    return {
      title: `${job.title} at ${job.company || 'Verified Employer'}${pay}`,
      description: truncateText(`${job.location || 'Remote'} · ${job.description || 'Verified escrow-backed opportunity on META-MOON-SW.'}`),
      canonicalUrl: `${origin}/job/${encodeURIComponent(route.id)}`,
      imageUrl: toAbsoluteUrl('/og-job.jpg', origin),
      robots: 'index, follow',
      ogType: 'website'
    };
  }

  if (route.kind === 'group') {
    const rows = await fetchSupabaseJson(env, `groups_tbl?id=eq.${encodeURIComponent(route.id)}&select=id,name,description,privacy,rules,members_count&limit=1`);
    const grp = rows?.[0];
    if (!grp || grp.privacy === 'Private') {
      return {
        title: grp?.privacy === 'Private' ? 'Private Group · META-MOON-SW' : SECTION_META.groups.title,
        description: grp?.privacy === 'Private'
          ? 'Sign up or request membership on META-MOON-SW to view this private community.'
          : SECTION_META.groups.description,
        canonicalUrl: `${origin}/group/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-group.jpg', origin),
        robots: grp?.privacy === 'Private' ? 'noindex, nofollow' : 'index, follow',
        ogType: 'website'
      };
    }
    let meta = {};
    if (grp.rules && String(grp.rules).trim().startsWith('{')) {
      try { meta = JSON.parse(grp.rules); } catch {}
    }
    const img = [meta.cover_url, meta.avatar_url].find(isValidPublicImageUrl);
    return {
      title: `${grp.name} · META-MOON-SW Group`,
      description: truncateText(grp.description || `${meta.category || 'Community'} on META-MOON-SW.`),
      canonicalUrl: `${origin}/group/${encodeURIComponent(route.id)}`,
      imageUrl: img ? toAbsoluteUrl(img, origin) : toAbsoluteUrl('/og-group.jpg', origin),
      robots: 'index, follow',
      ogType: 'website'
    };
  }

  if (route.kind === 'page') {
    const rows = await fetchSupabaseJson(env, `pages?id=eq.${encodeURIComponent(route.id)}&select=id,name,username,bio,category,profile_photo,cover_photo,city,followers_count&limit=1`);
    const pg = rows?.[0];
    if (!pg) {
      return {
        ...SECTION_META.profile,
        title: 'Creator Pages · META-MOON-SW',
        canonicalUrl: `${origin}/page/${encodeURIComponent(route.id)}`,
        imageUrl: toAbsoluteUrl('/og-profile.jpg', origin),
        ogType: 'website'
      };
    }
    const img = [pg.cover_photo, pg.profile_photo].find(isValidPublicImageUrl);
    return {
      title: `${pg.name}${pg.username ? ' (@' + pg.username + ')' : ''} · META-MOON-SW Page`,
      description: truncateText(pg.bio || `${pg.category || 'Digital Creator'}${pg.city ? ' · ' + pg.city : ''} · ${Number(pg.followers_count || 0)} followers on META-MOON-SW.`),
      canonicalUrl: `${origin}/page/${encodeURIComponent(route.id)}`,
      imageUrl: img ? toAbsoluteUrl(img, origin) : toAbsoluteUrl('/og-profile.jpg', origin),
      robots: 'index, follow',
      ogType: 'website'
    };
  }

  return {
    ...SECTION_META.home,
    canonicalUrl: `${origin}/`,
    imageUrl: toAbsoluteUrl('/og-metamoon.jpg', origin),
    ogType: 'website'
  };
}

function renderCrawlerHtml(meta) {
  const title = escHtml(meta.title);
  const desc = escHtml(meta.description);
  const img = escHtml(meta.imageUrl);
  const canonical = escHtml(meta.canonicalUrl);
  const robots = escHtml(meta.robots || 'index, follow');
  const ogType = escHtml(meta.ogType || 'website');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${title}</title>
<meta name="description" content="${desc}">
<meta name="robots" content="${robots}">
<link rel="canonical" href="${canonical}">
<meta property="og:site_name" content="META-MOON S.W">
<meta property="og:type" content="${ogType}">
<meta property="og:url" content="${canonical}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${desc}">
<meta property="og:image" content="${img}">
<meta property="og:image:secure_url" content="${img}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${desc}">
<meta name="twitter:image" content="${img}">
<style>
body{margin:0;background:#090518;color:#fff;font-family:system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}
.card{max-width:620px;width:100%;background:#12102c;border:1px solid rgba(255,211,77,.45);border-radius:18px;overflow:hidden;box-shadow:0 20px 50px rgba(0,0,0,.6)}
.card img{width:100%;aspect-ratio:1200/630;object-fit:cover;display:block}
.body{padding:18px 20px}
.body h1{margin:0 0 8px;font-size:20px;color:#ffd34d}
.body p{margin:0 0 14px;color:#d6defa;font-size:14px;line-height:1.5}
.cta{display:inline-block;padding:10px 16px;border-radius:10px;background:#ffd34d;color:#090518;font-weight:800;text-decoration:none;font-size:13px}
</style>
</head>
<body>
<div class="card">
  <img src="${img}" alt="${title}">
  <div class="body">
    <h1>${title}</h1>
    <p>${desc}</p>
    <a class="cta" href="${canonical}">Open in META-MOON-SW →</a>
  </div>
</div>
</body>
</html>`;
}

export async function onRequest(ctx) {
  const req = ctx.request;
  const url = new URL(req.url);

  if (isProtectedEdgePath(url.pathname)) {
    return new Response(
      JSON.stringify({
        error: 'Source files, SQL schemas, and deployment ZIPs are strictly restricted to verified META-MOON-SW platform owners.'
      }),
      {
        status: 403,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        }
      }
    );
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return ctx.next();
  }
  if (isStaticOrAssetPath(url.pathname)) {
    return ctx.next();
  }

  const ua = req.headers.get('user-agent') || '';
  const isCrawler = CRAWLER_UA_RE.test(ua) || url.searchParams.get('og_preview') === '1';
  if (!isCrawler) {
    return ctx.next();
  }

  const origin = url.origin && url.origin.startsWith('http') ? url.origin : DEFAULT_ORIGIN;
  const route = detectRoute(url);
  const meta = await resolveDynamicPreview(route, ctx.env || {}, origin);
  const html = renderCrawlerHtml(meta);

  return new Response(req.method === 'HEAD' ? null : html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=180',
      'X-Robots-Tag': meta.robots || 'index, follow'
    }
  });
}
