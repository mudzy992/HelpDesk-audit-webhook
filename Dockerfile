FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
RUN npm install --omit=dev
ENV NODE_ENV=production
EXPOSE 3080
CMD ["node", "server.js"]
