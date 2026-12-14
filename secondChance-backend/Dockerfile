FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY --chown=node:node . .
EXPOSE 3060
CMD ["node","app.js"]
